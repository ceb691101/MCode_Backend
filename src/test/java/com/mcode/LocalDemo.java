package com.mcode;

import org.springframework.boot.SpringApplication;

/**
 * Runs the backend on this machine without Oracle or WildFly, for trying the app end to end.
 * In-memory H2 database with demo users and materials; OTPs are printed in the console.
 *
 *   mvn spring-boot:test-run
 *
 * Then start the frontend (npm run dev) and open http://localhost:5173.
 * Demo login: mobile 077 123 4567, code from the console line "[DEV ONLY - SMS NOT SENT]".
 * Test code only: never packaged in the WAR.
 */
public class LocalDemo {

    public static void main(String[] args) {
        SpringApplication.from(MCodeApplication::main)
                .withAdditionalProfiles("dev", "local-demo")
                .run(args);
    }
}
