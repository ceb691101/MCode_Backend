package com.mcode.security;

import java.io.IOException;
import java.util.List;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import com.mcode.auth.SessionService;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Reads the session cookie on every request and, if the session is valid, marks the request as
 * authenticated with role EXT_USER. Nothing is kept in the servlet HttpSession; every request
 * is checked against the session store and REP_ROLE_NEW, so an ended session stops working immediately.
 * <p>
 * Not a Spring bean on purpose: it is added only inside the security filter chain, so the
 * servlet container does not run it a second time.
 */
public class SessionAuthenticationFilter extends OncePerRequestFilter {

    public static final String ROLE = "EXT_USER";
    private static final List<SimpleGrantedAuthority> AUTHORITIES = List.of(new SimpleGrantedAuthority("ROLE_" + ROLE));

    private final SessionService sessionService;
    private final SessionCookie sessionCookie;

    public SessionAuthenticationFilter(SessionService sessionService, SessionCookie sessionCookie) {
        this.sessionService = sessionService;
        this.sessionCookie = sessionCookie;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String token = sessionCookie.read(request);
        if (token != null) {
            sessionService.authenticate(token).ifPresentOrElse(session -> {
                SecurityContext context = SecurityContextHolder.createEmptyContext();
                context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(session, null, AUTHORITIES));
                SecurityContextHolder.setContext(context);
            }, () -> sessionCookie.clear(request, response));
        }
        try {
            chain.doFilter(request, response);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
