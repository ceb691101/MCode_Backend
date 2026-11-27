package com.mcode.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import com.mcode.auth.SessionService.AuthenticatedSession;

/** The logged-in session for the current request. Only call from endpoints that require login. */
public final class CurrentSession {

    private CurrentSession() {
    }

    public static AuthenticatedSession get() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof AuthenticatedSession session) {
            return session;
        }
        throw new IllegalStateException("No authenticated session for this request");
    }
}
