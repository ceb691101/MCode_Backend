package com.mcode.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import jakarta.servlet.http.Cookie;

/**
 * CSRF exactly as the browser app does it: read the XSRF-TOKEN cookie, send it back in the
 * X-XSRF-TOKEN header. Kept apart from the other tests because spring-security-test's csrf()
 * helper changes the CSRF token storage of the shared test context.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "test"})
class CsrfBrowserFlowTest {

    private static final String BODY = "{\"nic\":\"200011111111\"}";

    @Autowired MockMvc mvc;

    private Cookie bootstrap() throws Exception {
        MvcResult r = mvc.perform(get("/api/auth/csrf")).andExpect(status().isNoContent()).andReturn();
        Cookie xsrf = r.getResponse().getCookie("XSRF-TOKEN");
        assertThat(xsrf).isNotNull();
        assertThat(xsrf.isHttpOnly()).isFalse(); // the app must be able to read it
        assertThat(xsrf.getAttribute("SameSite")).isEqualTo("Strict");
        return xsrf;
    }

    /**
     * On WildFly the API runs under the /mcode context path but the web app is served at /.
     * The CSRF cookie must use Path=/ or page scripts at / cannot read it (bug found in local testing).
     */
    @Test
    void csrfCookieIsReadableByAppServedAtRoot_whenApiHasContextPath() throws Exception {
        MvcResult r = mvc.perform(get("/mcode/api/auth/csrf").contextPath("/mcode"))
                .andExpect(status().isNoContent()).andReturn();
        Cookie xsrf = r.getResponse().getCookie("XSRF-TOKEN");
        assertThat(xsrf).isNotNull();
        assertThat(xsrf.getPath()).isEqualTo("/");
    }

    @Test
    void cookieCopiedToHeader_isAccepted() throws Exception {
        Cookie xsrf = bootstrap();
        mvc.perform(post("/api/auth/otp/request").cookie(xsrf).header("X-XSRF-TOKEN", xsrf.getValue())
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isOk());
    }

    @Test
    void cookieWithoutHeader_isRejected() throws Exception {
        Cookie xsrf = bootstrap();
        mvc.perform(post("/api/auth/otp/request").cookie(xsrf)
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden());
    }

    @Test
    void headerNotMatchingCookie_isRejected() throws Exception {
        Cookie xsrf = bootstrap();
        mvc.perform(post("/api/auth/otp/request").cookie(xsrf).header("X-XSRF-TOKEN", "forged-value")
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden());
    }

    @Test
    void headerWithoutCookie_isRejected() throws Exception {
        Cookie xsrf = bootstrap();
        mvc.perform(post("/api/auth/otp/request").header("X-XSRF-TOKEN", xsrf.getValue())
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isForbidden());
    }
}
