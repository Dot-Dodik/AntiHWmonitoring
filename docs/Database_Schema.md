# Database Schema — PostgreSQL dan data deret waktu

Dokumen 3 dari 4 · revisi 1 · [Sistem](System_Design.md) · [API](Software_Architecture.md) · [Mesin](Monitoring_Engine.md)

DDL inti berikut dipisah menjadi skema pusat dan skema lokal agar dapat diuji bersama. Produksi memakai satu database pusat dan satu database per site. UUID dibuat oleh aplikasi. Tidak ada foreign key lintas database. Simpan waktu sebagai timestamptz dan tampilkan dengan zona IANA pengguna. Semua panjang retensi merupakan kebijakan awal.

## 1. Konfigurasi pusat

Tabel folder, host, service dan rule adalah proyeksi draft terkini. Snapshot revisi bersifat lengkap dan tidak dapat diubah oleh role runtime. Simpan versi skema, referensi plugin, relasi parent dan ruleset dalam manifest. Gunakan transaksi dengan pemeriksaan ETag saat membuat revisi.

```sql
CREATE SCHEMA cfg;
CREATE TABLE cfg.site (
 id uuid PRIMARY KEY, name text UNIQUE NOT NULL, timezone text NOT NULL
);
CREATE TABLE cfg.folder (
 id uuid PRIMARY KEY, parent_id uuid REFERENCES cfg.folder,
 name text NOT NULL, attrs jsonb NOT NULL DEFAULT '{}',
 UNIQUE NULLS NOT DISTINCT(parent_id,name), CHECK(id <> parent_id)
);
CREATE TABLE cfg.host (
 id uuid PRIMARY KEY, site_id uuid NOT NULL REFERENCES cfg.site,
 folder_id uuid NOT NULL REFERENCES cfg.folder, name text NOT NULL UNIQUE,
 source_ref text NOT NULL, labels jsonb NOT NULL DEFAULT '{}',
 archived_at timestamptz
);
CREATE INDEX host_scope ON cfg.host(site_id,folder_id);
CREATE TABLE cfg.service (
 id uuid PRIMARY KEY, host_id uuid NOT NULL REFERENCES cfg.host,
 plugin text NOT NULL, item text NOT NULL DEFAULT '', display_name text NOT NULL,
 lifecycle text NOT NULL CHECK(lifecycle IN ('new','active','vanished','ignored')),
 interval_s integer NOT NULL CHECK(interval_s>0),
 UNIQUE(host_id,plugin,item)
);
CREATE TABLE cfg.rule (
 id uuid PRIMARY KEY, folder_id uuid NOT NULL REFERENCES cfg.folder,
 ruleset text NOT NULL, position integer NOT NULL, conditions jsonb NOT NULL,
 params jsonb NOT NULL, enabled boolean NOT NULL DEFAULT true,
 UNIQUE(folder_id,ruleset,position) DEFERRABLE INITIALLY DEFERRED
);
CREATE TABLE cfg.revision (
 rev bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 base_rev bigint REFERENCES cfg.revision, manifest jsonb NOT NULL,
 sha256 bytea NOT NULL CHECK(octet_length(sha256)=32),
 author text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE cfg.activation (
 rev bigint REFERENCES cfg.revision, site_id uuid REFERENCES cfg.site,
 phase text NOT NULL CHECK(phase IN ('pending','ready','active','failed','superseded')),
 detail text, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(rev,site_id)
);
CREATE UNIQUE INDEX one_active ON cfg.activation(site_id) WHERE phase='active';
CREATE TABLE cfg.request (
 actor text, operation text, idem_key text, body_hash bytea NOT NULL,
 response jsonb NOT NULL, expires_at timestamptz NOT NULL,
 PRIMARY KEY(actor,operation,idem_key)
);
CREATE TABLE cfg.audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, actor text NOT NULL,
 action text NOT NULL, target text NOT NULL, diff jsonb NOT NULL,
 at_time timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE cfg.projection (
 object_id uuid PRIMARY KEY, site_id uuid NOT NULL REFERENCES cfg.site,
 generation bigint NOT NULL, seq bigint NOT NULL, state text NOT NULL,
 observed_at timestamptz NOT NULL, summary text NOT NULL
);
CREATE INDEX status_page ON cfg.projection(site_id,state,object_id);
CREATE TABLE cfg.watermark (
 site_id uuid REFERENCES cfg.site, stream text, last_offset bigint NOT NULL,
 PRIMARY KEY(site_id,stream)
);
```

Gunakan PostgreSQL 15+ untuk NULLS NOT DISTINCT. Cegah siklus folder dan benturan UUID host/service di compiler. Saat aktivasi, ubah baris lama menjadi superseded lalu tandai revisi baru active dalam transaksi yang sama. Revisi rollback boleh memiliki hash identik.

## 2. Runtime per site

Setiap host dan service punya object_id global. generation naik ketika host dipindahkan, seq naik untuk setiap perubahan yang direplikasi. epoch lease hanya berlaku dalam satu shard. Gunakan row lock pada lease untuk memagari penulis lama.

```sql
CREATE SCHEMA rt;
CREATE TABLE rt.lease (
 shard smallint PRIMARY KEY CHECK(shard BETWEEN 0 AND 63),
 owner_id uuid NOT NULL, epoch bigint NOT NULL CHECK(epoch>0),
 valid_until timestamptz NOT NULL
);
CREATE TABLE rt.object (
 id uuid PRIMARY KEY, host_id uuid NOT NULL, shard smallint NOT NULL REFERENCES rt.lease,
 generation bigint NOT NULL CHECK(generation>0), rev bigint NOT NULL,
 kind text NOT NULL CHECK(kind IN ('host','service')),
 CHECK((kind='host')=(id=host_id))
);
CREATE INDEX by_host ON rt.object(host_id);
CREATE TABLE rt.current_state (
 object_id uuid PRIMARY KEY REFERENCES rt.object, seq bigint NOT NULL DEFAULT 0,
 last_slot bigint NOT NULL DEFAULT -1, observed_at timestamptz,
 hard text NOT NULL DEFAULT 'PENDING', candidate text, attempts integer NOT NULL DEFAULT 0,
 incident_id uuid, next_due timestamptz NOT NULL, summary text NOT NULL DEFAULT '',
 CHECK(attempts>=0), CHECK(hard IN ('PENDING','OK','WARN','CRIT','UNKNOWN','UP','DOWN','UNREACH'))
) WITH (fillfactor=75);
CREATE TABLE rt.control (
 id uuid PRIMARY KEY, object_id uuid NOT NULL REFERENCES rt.object,
 kind text NOT NULL CHECK(kind IN ('ack','downtime','comment')),
 actor text NOT NULL, reason text NOT NULL, starts_at timestamptz NOT NULL,
 ends_at timestamptz, incident_id uuid, sticky boolean NOT NULL DEFAULT false,
 CHECK(ends_at IS NULL OR ends_at>starts_at)
);
CREATE INDEX control_lookup ON rt.control(object_id,starts_at);
CREATE TABLE rt.history (
 at_time timestamptz NOT NULL, event_id uuid NOT NULL, object_id uuid NOT NULL,
 seq bigint NOT NULL, old_state text NOT NULL, new_state text NOT NULL,
 context jsonb NOT NULL, PRIMARY KEY(at_time,event_id)
) PARTITION BY RANGE(at_time);
CREATE TABLE rt.history_default PARTITION OF rt.history DEFAULT;
CREATE INDEX history_lookup ON rt.history(object_id,at_time DESC);
CREATE TABLE rt.stream (
 name text PRIMARY KEY, high_water bigint NOT NULL DEFAULT 0
);
CREATE TABLE rt.outbox (
 stream text REFERENCES rt.stream, offset_no bigint, event_id uuid UNIQUE NOT NULL,
 payload jsonb NOT NULL, available_at timestamptz NOT NULL DEFAULT now(),
 tries integer NOT NULL DEFAULT 0, delivered_at timestamptz,
 PRIMARY KEY(stream,offset_no)
);
CREATE INDEX pending_events ON rt.outbox(available_at) WHERE delivered_at IS NULL;
CREATE TABLE rt.delivery (
 incident_id uuid, rule_id uuid, recipient text, channel text, phase text,
 step integer, due_at timestamptz NOT NULL, status text NOT NULL,
 provider_id text, PRIMARY KEY(incident_id,rule_id,recipient,channel,phase,step)
);
CREATE INDEX delivery_due ON rt.delivery(due_at) WHERE status='queued';
CREATE TABLE rt.command (
 id uuid PRIMARY KEY, object_id uuid NOT NULL REFERENCES rt.object,
 expected_seq bigint NOT NULL, expires_at timestamptz NOT NULL,
 payload jsonb NOT NULL, result jsonb
);
```

## 3. Transaksi dan query

- Untuk satu batch shard, kunci lease, cek owner, epoch dan valid_until dengan clock_timestamp(). Kunci objek sesuai urutan UUID. Tolak generation, rev atau slot usang. Periksa domain state sesuai kind di Rust. Gunakan transaksi pendek tanpa I/O jaringan.
- Perbarui current_state, tulis history saat transisi, simpan keputusan delivery dan outbox dalam commit yang sama. Alokasikan offset kontigu dengan UPDATE rt.stream SET high_water=high_water+1 WHERE name=$1 RETURNING high_water. Pisahkan stream per shard dan tujuan. Hindari sequence SQL untuk offset yang wajib tanpa celah.
- Pusat mengunci watermark dan hanya memproses offset berikutnya. Verifikasi pemilik sesuai manifest aktif. Terapkan proyeksi dengan syarat tuple (generation,seq) lebih besar. Commit watermark dan proyeksi bersama. Proses ulang offset lama cukup mengembalikan ACK.
- Replikasi history ke tabel pusat dengan bentuk sama seperti rt.history, sertakan site dan generation di context. event_id dan at_time harus stabil saat retry. Dedup lintas partisi bergantung pada watermark. Kirim checkpoint freshness per batch, termasuk objek yang statusnya tidak berubah.
- Recovery memakai snapshot konsisten pada offset H lalu replay H+1. Jangan hapus outbox yang belum diakui. Salin history yang belum terangkut sebelum memangkas partisi.

Contoh daftar masalah setelah filter otorisasi site dan objek. Gunakan parameter cursor UUID nol untuk halaman pertama.

```sql
PREPARE problems(uuid,text,uuid,uuid[]) AS
SELECT object_id,summary,observed_at FROM cfg.projection
WHERE site_id=$1 AND state=$2 AND object_id>$3 AND object_id=ANY($4)
ORDER BY object_id LIMIT 100;
```

Untuk cakupan besar ganti array dengan join tabel akses yang terindeks. Ukur EXPLAIN ANALYZE pada distribusi status realistis.

## 4. Penyimpanan lanjutan yang belum tercakup DDL inti

| Relasi tambahan | Kunci dan data | Aturan |
|---|---|---|
| principal, role_binding, contact_member | subject, role, scope_id dan group_id | unik per lingkup, invalidasi cache saat perubahan |
| discovery_run, discovery_item | run_id, host_id, rev, plugin, item, diff | accept hanya pada rev yang cocok |
| package, rollout | digest, os, signature_ref, host_id, status | unik per host dan digest |
| inventory_snapshot | host_id, observed_at, blob_ref, hash | simpan hanya perubahan |
| event_case | site_id, correlation_key, first_at, last_at, count, state | satu kasus terbuka per kunci |
| bi_node, bi_edge, time_period | rev, node_id, child_id, expression, timezone | validasi DAG dan kalender |
| dashboard, saved_view, report_job | owner, ACL, spec, schedule, next_run | cek izin saat render dan unduh |
| schedule_checkpoint, flap_window | shard, object_id, slot, ring, timer | persist bersama state bila memengaruhi notifikasi |
| notification_policy, routing_decision | rev, rule_id, incident_id, reason, recipients | pertahankan daftar penerima asli untuk recovery |

## 5. Metrik dan retensi

Gunakan nama metrik stabil seperti filesystem_used_ratio dengan label site_id, host_id dan object_id. Nilai 0,82 berarti 82%. Jangan masukkan output, UUID insiden atau timestamp sebagai label. Tulis batch ke spool lokal ber-checksum. Gunakan timestamp observasi yang sama saat retry dan uji perilaku deduplikasi backend. Data metrik dan transaksi status tidak atomik. Catat gap jika proses mati di antara keduanya.

Raw 30 hari, rollup 5 menit 180 hari dan 1 jam 2 tahun melalui job agregasi ke penyimpanan dengan retensi terpisah. Simpan min, max, sum, count dan delta counter yang sudah menangani reset. Hitung rata-rata dari sum/count. Gap tetap kosong. Availability dihitung dari history, bukan rata-rata kode status.

Buat partisi harian UTC tujuh hari ke depan sebelum ingest. Default hanya untuk darurat dan harus dipantau. Simpan history lokal 14 hari, pusat 90 hari, arsip 2 tahun, audit 365 hari dan outbox terkonfirmasi 24 jam. Simpan state pembuka periode saat arsip. Pantau dead tuples, WAL dan umur transaksi. Uji migrasi dengan pola tambah kolom, backfill bertahap, alihkan pembaca, baru hapus kolom usang.

## 6. Batas verifikasi

DDL inti dan PREPARE di atas berhasil dijalankan pada PostgreSQL 16.2 mode satu pengguna. Uji insert menolak service dengan kombinasi host, plugin dan item yang sama serta event_id outbox berulang. Uji ini belum mencakup konkurensi lease, failover, migrasi data nyata, performa atau relasi tambahan pada bagian 4.
