package ru.zeker.keymaster.admin.session;

import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.util.Secrets;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

@ApplicationScoped
public class AdminSessionStore {

    private static final int TOKEN_BYTES = 32;
    private static final Pattern SESSION_ID_FORMAT = Pattern.compile("^[A-Za-z0-9_-]{43}$");

    private final AdminUiConfig config;
    private final SecureRandom random;
    private final Clock clock;
    private final ConcurrentHashMap<String, AdminSession> sessions = new ConcurrentHashMap<>();
    private final ReentrantLock registrationLock = new ReentrantLock();

    public AdminSessionStore(AdminUiConfig config, SecureRandom random, Clock clock) {
        this.config = config;
        this.random = random;
        this.clock = clock;
    }

    public String newToken() {
        byte[] raw = new byte[TOKEN_BYTES];
        random.nextBytes(raw);
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } finally {
            Secrets.wipe(raw);
        }
    }

    public String hashSessionId(String rawSessionId) {
        if (rawSessionId == null || !SESSION_ID_FORMAT.matcher(rawSessionId).matches()) {
            return null;
        }
        return Secrets.sha256Hex(rawSessionId);
    }

    public Optional<AdminSession> find(String rawSessionId) {
        String hash = hashSessionId(rawSessionId);
        return hash == null ? Optional.empty() : Optional.ofNullable(sessions.get(hash));
    }

    public void register(AdminSession session) {
        Instant now = clock.instant();
        purgeExpired(now);

        registrationLock.lock();
        try {
            purgeExpired(now);
            if (sessions.size() >= config.maxSessions()) {
                throw new AdminSessionLimitException();
            }
            AdminSession previous = sessions.putIfAbsent(session.sessionIdHash(), session);
            if (previous != null) {
                throw new IllegalStateException("Admin session already exists");
            }
        } finally {
            registrationLock.unlock();
        }
    }

    public boolean remove(String rawSessionId) {
        String hash = hashSessionId(rawSessionId);
        return hash != null && sessions.remove(hash) != null;
    }

    public boolean remove(AdminSession session) {
        return sessions.remove(session.sessionIdHash(), session);
    }

    public List<AdminSession> purgeExpired(Instant now) {
        List<AdminSession> removed = new ArrayList<>();
        for (var entry : sessions.entrySet()) {
            AdminSession session = entry.getValue();
            if (session.isExpired(now) && sessions.remove(entry.getKey(), session)) {
                removed.add(session);
            }
        }
        return removed;
    }

    public void clear() {
        sessions.clear();
    }

    public int size() {
        return sessions.size();
    }
}
