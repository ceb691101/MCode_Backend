package com.mcode.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.mcode.security.ReportRateLimiter;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    private final ReportRateLimiter reportRateLimiter;

    public WebConfig(ReportRateLimiter reportRateLimiter) {
        this.reportRateLimiter = reportRateLimiter;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(reportRateLimiter).addPathPatterns("/api/reports/**");
    }
}
