package com.mcode;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.logging.LoggingApplicationListener;

class WarLoggingTest {

    @Test
    void warStartup_doesNotTakeOverServerLogging() {
        SpringApplicationBuilder builder = new SpringApplicationBuilder();
        assertThat(builder.application().getListeners()).hasAtLeastOneElementOfType(LoggingApplicationListener.class);
        new MCodeApplication().configure(builder);
        assertThat(builder.application().getListeners()).noneMatch(l -> l instanceof LoggingApplicationListener);
        assertThat(builder.application().getListeners()).isNotEmpty();
    }
}
