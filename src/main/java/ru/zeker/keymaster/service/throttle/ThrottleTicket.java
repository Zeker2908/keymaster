package ru.zeker.keymaster.service.throttle;

public interface ThrottleTicket {

    void success();

    void refund();
}
