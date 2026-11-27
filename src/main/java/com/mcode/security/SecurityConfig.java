package com.mcode.security;

import java.io.IOException;
import java.util.Map;
import java.util.function.Supplier;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfTokenRequestHandler;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.util.StringUtils;

import com.mcode.auth.SessionService;
import com.mcode.config.SecurityProperties;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Security rules for the whole API.
 * <ul>
 *   <li>Deny by default: any path not listed below is refused.</li>
 *   <li>Only the OTP request/verify endpoints, the CSRF bootstrap and the health check are open;
 *       everything else needs a valid session (role EXT_USER).</li>
 *   <li>No CORS configuration at all, so browsers only allow calls from the same origin.</li>
 *   <li>CSRF tokens on every POST, including login (prevents login CSRF), on top of SameSite=Strict cookies.</li>
 *   <li>No HTTP Basic, no form login, no servlet HttpSession, no generated default password.</li>
 * </ul>
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public CsrfTokenRepository csrfTokenRepository(SecurityProperties properties) {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        // Path=/ so the web app (served at /, not under the API's /mcode context path) can read
        // the token and send it back in the X-XSRF-TOKEN header. Browsers only expose a cookie to
        // page scripts when the page path is inside the cookie path.
        repository.setCookiePath("/");
        repository.setCookieCustomizer(c -> c.secure(properties.session().cookieSecure()).sameSite("Strict"));
        return repository;
    }

    @Bean
    public SecurityFilterChain apiSecurity(HttpSecurity http, SessionService sessionService, SessionCookie sessionCookie,
                                           CsrfTokenRepository csrfTokenRepository, ObjectMapper objectMapper) throws Exception {
        http
            .csrf(csrf -> csrf
                    .csrfTokenRepository(csrfTokenRepository)
                    .csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler()))
            .cors(AbstractHttpConfigurer::disable)
            .httpBasic(AbstractHttpConfigurer::disable)
            .formLogin(AbstractHttpConfigurer::disable)
            .logout(AbstractHttpConfigurer::disable)
            .requestCache(AbstractHttpConfigurer::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .addFilterBefore(new SessionAuthenticationFilter(sessionService, sessionCookie), AnonymousAuthenticationFilter.class)
            .authorizeHttpRequests(auth -> auth
                    .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                    .requestMatchers(HttpMethod.GET, "/api/health").permitAll()
                    .requestMatchers(HttpMethod.GET, "/api/auth/csrf").permitAll()
                    .requestMatchers(HttpMethod.POST, "/api/auth/otp/request", "/api/auth/otp/verify").permitAll()
                    .requestMatchers("/api/**").hasRole(SessionAuthenticationFilter.ROLE)
                    .anyRequest().denyAll())
            .exceptionHandling(ex -> ex
                    .authenticationEntryPoint((req, res, e) ->
                            writeError(res, objectMapper, HttpStatus.UNAUTHORIZED, "Please log in to continue."))
                    .accessDeniedHandler((req, res, e) -> {
                        if (e instanceof CsrfException) {
                            writeError(res, objectMapper, HttpStatus.FORBIDDEN, "This page has expired. Reload the page and try again.");
                        } else {
                            writeError(res, objectMapper, HttpStatus.FORBIDDEN, "You do not have access to this.");
                        }
                    }))
            .headers(h -> h
                    .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'"))
                    .frameOptions(f -> f.deny())
                    .referrerPolicy(r -> r.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                    .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000)));

        return http.build();
    }

    /** Replaces Spring Boot's default in-memory user (and the generated password it prints in the log) with nothing. */
    @Bean
    public UserDetailsService noUsers() {
        return new InMemoryUserDetailsManager();
    }

    private static void writeError(HttpServletResponse response, ObjectMapper mapper, HttpStatus status, String message) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        mapper.writeValue(response.getOutputStream(), Map.of("error", message));
    }

    /**
     * CSRF handling for a single-page app (Spring Security reference recipe): the token is sent in
     * a readable XSRF-TOKEN cookie and the app copies it into the X-XSRF-TOKEN header.
     * Calling csrfToken.get() makes sure the cookie is issued on the first request.
     */
    static final class SpaCsrfTokenRequestHandler implements CsrfTokenRequestHandler {
        private final CsrfTokenRequestHandler plain = new CsrfTokenRequestAttributeHandler();
        private final CsrfTokenRequestHandler xor = new XorCsrfTokenRequestAttributeHandler();

        @Override
        public void handle(HttpServletRequest request, HttpServletResponse response, Supplier<CsrfToken> csrfToken) {
            this.xor.handle(request, response, csrfToken);
            csrfToken.get();
        }

        @Override
        public String resolveCsrfTokenValue(HttpServletRequest request, CsrfToken csrfToken) {
            String headerValue = request.getHeader(csrfToken.getHeaderName());
            return (StringUtils.hasText(headerValue) ? this.plain : this.xor).resolveCsrfTokenValue(request, csrfToken);
        }
    }
}
