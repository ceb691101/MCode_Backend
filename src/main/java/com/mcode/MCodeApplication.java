package com.mcode;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.logging.LoggingApplicationListener;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.web.servlet.support.SpringBootServletInitializer;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

import java.util.stream.Collectors;

@SpringBootApplication
@ConfigurationPropertiesScan
@EnableAsync
@EnableScheduling
public class MCodeApplication extends SpringBootServletInitializer {

    /**
     * Profiles for this application only. On a shared WildFly, the standard
     * {@code spring.profiles.active} system property would also switch every other Spring
     * application on the server (e.g. NCRE), so MCode reads its own setting:
     * system property {@code mcode.profiles} or environment variable {@code MCODE_PROFILES}.
     */
    static final String PROFILES_PROPERTY = "mcode.profiles";
    static final String PROFILES_ENV = "MCODE_PROFILES";

    @Override
    protected SpringApplicationBuilder configure(SpringApplicationBuilder builder) {
        String profiles = System.getProperty(PROFILES_PROPERTY);
        if (profiles == null || profiles.isBlank()) {
            profiles = System.getenv(PROFILES_ENV);
        }
        if (profiles != null && !profiles.isBlank()) {
            builder.profiles(profiles.trim().split("\\s*,\\s*"));
        }
        leaveLoggingToWildFly(builder);
        return builder.sources(MCodeApplication.class);
    }

    /**
     * In WildFly, logging belongs to the server (subsystem=logging). Spring Boot's own logging
     * set-up would re-configure java.util.logging for the whole JVM when the WAR starts: normal
     * lines then stop reaching server.log for every application on the server (seen on the local
     * WildFly). So the WAR does not run it; log levels and files are set with jboss-cli instead.
     * Running from main() (tests, local demo) keeps Spring Boot's logging.
     */
    static void leaveLoggingToWildFly(SpringApplicationBuilder builder) {
        builder.application().setListeners(builder.application().getListeners().stream()
                .filter(l -> !(l instanceof LoggingApplicationListener))
                .collect(Collectors.toList()));
    }

    public static void main(String[] args) {
        SpringApplication.run(MCodeApplication.class, args);
    }
}
