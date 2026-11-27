package com.mcode.config;

import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

/**
 * Small bounded pool for sending SMS in the background.
 * Sending is asynchronous so a registered and an unregistered mobile number get a reply in
 * the same time; otherwise the response time would reveal which numbers are registered.
 * The queue is bounded and drops work when full, so a flood of requests cannot exhaust memory.
 */
@Configuration
public class AsyncConfig {

    public static final String SMS_EXECUTOR = "smsExecutor";

    @Bean(name = SMS_EXECUTOR)
    public Executor smsExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(4);
        executor.setQueueCapacity(200);
        executor.setThreadNamePrefix("mcode-sms-");
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.DiscardPolicy());
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(15);
        executor.initialize();
        return executor;
    }
}
