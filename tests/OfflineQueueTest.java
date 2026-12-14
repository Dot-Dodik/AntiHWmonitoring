package id.hwmonitoring.agent;

public class OfflineQueueTest {
    public static void main(String[] args) {
        OfflineQueue q = new OfflineQueue();
        StringBuilder log = new StringBuilder();
        q.send("lab", "old", 10, (body, ms, replay) -> -1);
        q.send("lab", "later", 20, (body, ms, replay) -> 503);
        q.send("lab", "live", 30, (body, ms, replay) -> replay ? 429 : 204);
        assert q.size() == 2;
        q.send("lab", "new", 40, (body, ms, replay) -> {
            log.append(body).append(ms).append(replay);
            return 204;
        });
        assert log.toString().equals("new40falseold10truelater20true");
        assert q.size() == 0;
        for (int i = 0; i < 130; i++) q.send("lab", "x", i, (b,t,r) -> 503);
        assert q.size() == 120;
        q.send("lab", "x", 140, (b,t,r) -> 204);
        assert q.size() == 112;
        q.send("other", "x", 150, (b,t,r) -> { assert !r; return 401; });
        assert q.size() == 0;
        q.send("other", "x", 160, (b,t,r) -> 408);
        q.send("other", "x", 86500000L, (b,t,r) -> { assert !r; return 204; });
        assert q.size() == 0;
        System.out.println("PASS Android queue, retry order, expiry, scope and capacity");
    }
}
