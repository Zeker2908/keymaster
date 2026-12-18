package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.TooManyRequestsException;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Общий движок троттлинга по фиксированным временным окнам.
 *
 * <p>Каждое измерение (например, IP или пара IP + логин) имеет собственный кэш
 * счётчиков и резервируется атомарно вместе с остальными: попытка либо проходит
 * по всем лимитам, либо откатывает уже сделанные резервации. При успехе измерения
 * с политикой {@link Attempt.OnSuccess#RESET} сбрасываются, а с политикой
 * {@link Attempt.OnSuccess#DECREMENT} возвращают зарезервированную единицу.</p>
 */
@Slf4j
final class WindowThrottle {

    private static final Duration MIN_CACHE_EXPIRATION = Duration.ofMinutes(15);
    private static final Duration MISSING_IP_LOG_INTERVAL = Duration.ofMinutes(1);
    private static final long MAXIMUM_SIZE = 100_000;

    private final String name;
    private final Clock clock;
    private final List<Cache<Object, WindowCounter>> caches;
    private final AtomicReference<Instant> lastMissingIpWarning = new AtomicReference<>();

    /**
     * Caffeine обеспечивает атомарность операций с каждым счётчиком по отдельности,
     * но одна попытка затрагивает несколько счётчиков. Блокировка гарантирует,
     * что резервирование, подтверждение и возврат выполняются атомарно.
     */
    private final ReentrantLock lock = new ReentrantLock();

    WindowThrottle(String name, Clock clock, Ticker ticker, List<DimensionSpec> dimensions) {
        this.name = name;
        this.clock = clock;

        Duration maxWindow = null;
        for (DimensionSpec dimension : dimensions) {
            Duration window = requirePositiveWindow(dimension.window(), dimension.label());
            if (maxWindow == null || window.compareTo(maxWindow) > 0) {
                maxWindow = window;
            }
        }
        if (maxWindow == null) {
            throw new IllegalArgumentException(name + " must define at least one dimension");
        }

        Duration expiration = maxWindow.compareTo(MIN_CACHE_EXPIRATION) >= 0
                ? maxWindow
                : MIN_CACHE_EXPIRATION;

        List<Cache<Object, WindowCounter>> created = new ArrayList<>(dimensions.size());
        for (int i = 0; i < dimensions.size(); i++) {
            created.add(createCache(expiration, ticker));
        }
        this.caches = List.copyOf(created);
    }

    ThrottleTicket acquire(List<Attempt> attempts) {
        lock.lock();
        try {
            List<Reservation> reservations = new ArrayList<>(attempts.size());

            try {
                for (Attempt attempt : attempts) {
                    reservations.add(reserve(attempt));
                }

                return new Ticket(reservations);
            } catch (LimitExceeded e) {
                for (int i = reservations.size() - 1; i >= 0; i--) {
                    reservations.get(i).decrement();
                }
                throw e.toException();
            }
        } finally {
            lock.unlock();
        }
    }

    void warnMissingIp() {
        Instant now = clock.instant();
        Instant last = lastMissingIpWarning.get();

        if (last != null && Duration.between(last, now).compareTo(MISSING_IP_LOG_INTERVAL) < 0) {
            return;
        }

        if (lastMissingIpWarning.compareAndSet(last, now)) {
            log.warn("{}: client IP is missing or invalid; IP-based limits are skipped", name);
        }
    }

    private Reservation reserve(Attempt attempt) {
        Cache<Object, WindowCounter> cache = caches.get(attempt.dimension());
        Instant now = clock.instant();
        WindowCounter counter = cache.getIfPresent(attempt.key());

        if (counter == null || counter.isExpired(now, attempt.window())) {
            counter = new WindowCounter(now, 0);
        }

        if (counter.attempts() >= attempt.maxAttempts()) {
            throw new LimitExceeded(remaining(counter, attempt.window(), now));
        }

        cache.put(attempt.key(), new WindowCounter(counter.windowStartedAt(), counter.attempts() + 1));

        return new Reservation(cache, attempt.key(), counter.windowStartedAt(), attempt.onSuccess());
    }

    private Duration remaining(WindowCounter counter, Duration window, Instant now) {
        Duration left = Duration.between(now, counter.windowStartedAt().plus(window));
        return left.isNegative() ? Duration.ZERO : left;
    }

    private Duration requirePositiveWindow(Duration window, String label) {
        if (window == null || window.isZero() || window.isNegative()) {
            throw new IllegalStateException(name + " " + label + " must be positive");
        }
        return window;
    }

    private static Cache<Object, WindowCounter> createCache(Duration expiration, Ticker ticker) {
        return Caffeine.newBuilder()
                .maximumSize(MAXIMUM_SIZE)
                .expireAfterWrite(expiration)
                .ticker(ticker)
                .build();
    }

    static String normalizeIp(String ip) {
        if (StringUtils.isBlank(ip)) {
            return null;
        }

        try {
            InetAddress address = InetAddress.ofLiteral(ip.trim());

            if (address instanceof Inet6Address) {
                return "v6:" + HexFormat.of().formatHex(address.getAddress(), 0, 8);
            }

            return "v4:" + address.getHostAddress();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    record DimensionSpec(String label, Duration window) {
    }

    record Attempt(int dimension, Object key, int maxAttempts, Duration window, OnSuccess onSuccess) {

        enum OnSuccess {
            RESET,
            DECREMENT,
            KEEP
        }

        static Attempt reset(int dimension, Object key, int maxAttempts, Duration window) {
            return new Attempt(dimension, key, maxAttempts, window, OnSuccess.RESET);
        }

        static Attempt decrement(int dimension, Object key, int maxAttempts, Duration window) {
            return new Attempt(dimension, key, maxAttempts, window, OnSuccess.DECREMENT);
        }

        static Attempt keep(int dimension, Object key, int maxAttempts, Duration window) {
            return new Attempt(dimension, key, maxAttempts, window, OnSuccess.KEEP);
        }
    }

    record PairKey(String ip, String subject) {
    }

    private final class Ticket implements ThrottleTicket {

        private final List<Reservation> reservations;
        private final AtomicBoolean settled = new AtomicBoolean();

        private Ticket(List<Reservation> reservations) {
            this.reservations = reservations;
        }

        @Override
        public void success() {
            if (!settled.compareAndSet(false, true)) {
                return;
            }

            lock.lock();
            try {
                for (Reservation reservation : reservations) {
                    switch (reservation.onSuccess()) {
                        case RESET -> reservation.invalidate();
                        case DECREMENT -> reservation.decrement();
                        case KEEP -> {
                            // Счётчик остаётся израсходованным.
                        }
                    }
                }
            } finally {
                lock.unlock();
            }
        }

        @Override
        public void refund() {
            if (!settled.compareAndSet(false, true)) {
                return;
            }

            lock.lock();
            try {
                for (Reservation reservation : reservations) {
                    reservation.decrement();
                }
            } finally {
                lock.unlock();
            }
        }
    }

    private record Reservation(
            Cache<Object, WindowCounter> cache,
            Object key,
            Instant windowStartedAt,
            Attempt.OnSuccess onSuccess
    ) {

        /**
         * Возвращает одну единицу счётчика только в том случае, если он всё ещё относится
         * к тому временному окну, в котором была зарезервирована попытка.
         */
        void decrement() {
            cache.asMap().computeIfPresent(key, (_, current) -> {
                if (!current.windowStartedAt().equals(windowStartedAt)) {
                    return current;
                }

                return current.attempts() <= 1
                        ? null
                        : new WindowCounter(current.windowStartedAt(), current.attempts() - 1);
            });
        }

        void invalidate() {
            cache.invalidate(key);
        }
    }

    private record WindowCounter(Instant windowStartedAt, int attempts) {

        boolean isExpired(Instant now, Duration window) {
            return !now.isBefore(windowStartedAt.plus(window));
        }
    }

    private static final class LimitExceeded extends RuntimeException {

        private final Duration retryAfter;

        private LimitExceeded(Duration retryAfter) {
            super(null, null, false, false);
            this.retryAfter = retryAfter;
        }

        private KeyMasterException toException() {
            return new TooManyRequestsException(retryAfter);
        }
    }
}
