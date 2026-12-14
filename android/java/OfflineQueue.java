package id.hwmonitoring.agent;

import java.util.ArrayDeque;

// Owned by the activity's single worker. Never retain the transport or its token.
final class OfflineQueue {
    interface Transport { int post(String json, long ms, boolean replay); }
    private static final class Entry {
        final long ms;
        final String json;
        Entry(long ms, String json) { this.ms = ms; this.json = json; }
    }
    private final ArrayDeque<Entry> pending = new ArrayDeque<>();
    private String scope;
    int size() { return pending.size(); }
    private boolean temporary(int code) {
        return code < 0 || code == 408 || code == 429 || code >= 500;
    }
    int send(String destination, String json, long now, Transport transport) {
        if (!destination.equals(scope)) {
            pending.clear();
            scope = destination;
        }
        while (!pending.isEmpty() && pending.peek().ms < now - 86390000L) pending.remove();
        int code = transport.post(json, now, false);
        if (temporary(code)) {
            if (pending.size() == 120) pending.remove();
            pending.add(new Entry(now, json));
        } else if (code == 204) {
            for (int i = 0; i < 8 && !pending.isEmpty(); i++) {
                Entry e = pending.peek();
                int result = transport.post(e.json, e.ms, true);
                if (result != 204 && result != 400 && result != 413) break;
                pending.remove();
            }
        }
        return code;
    }
}
