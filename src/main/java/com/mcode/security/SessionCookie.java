package com.mcode.security;

import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import com.mcode.config.SecurityProperties;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The session cookie: HttpOnly (scripts cannot read it), Secure (HTTPS only), SameSite=Strict
 * (not sent on requests started by other sites), scoped to this application's path, and with no
 * Max-Age so it disappears when the browser closes.
 */
@Component
public class SessionCookie {

    private final SecurityProperties.Session settings;

    public SessionCookie(SecurityProperties properties) {
        this.settings = properties.session();
    }

    public String read(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        String value = null;
        for (Cookie c : cookies) {
            if (settings.cookieName().equals(c.getName())) {
                if (value != null) {
                    return null; // two cookies with our name: refuse rather than guess
                }
                value = c.getValue();
            }
        }
        return value;
    }

    public void write(HttpServletRequest request, HttpServletResponse response, String token) {
        response.addHeader(HttpHeaders.SET_COOKIE, build(request, token, false).toString());
    }

    public void clear(HttpServletRequest request, HttpServletResponse response) {
        response.addHeader(HttpHeaders.SET_COOKIE, build(request, "", true).toString());
    }

    private ResponseCookie build(HttpServletRequest request, String value, boolean expire) {
        String path = request.getContextPath() == null || request.getContextPath().isEmpty() ? "/" : request.getContextPath();
        ResponseCookie.ResponseCookieBuilder b = ResponseCookie.from(settings.cookieName(), value)
                .httpOnly(true)
                .secure(settings.cookieSecure())
                .sameSite("Strict")
                .path(path);
        if (expire) {
            b.maxAge(0);
        }
        return b.build();
    }
}
