package com.mcode.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.mcode.MutableClock;
import com.mcode.audit.AuditLog;
import com.mcode.report.material.MaterialDetailsRepository;
import com.mcode.report.material.MaterialDetailsRepository.MaterialRow;
import com.mcode.report.material.MaterialDetailsRepository.ProvinceStockRow;
import com.mcode.report.material.MaterialDetailsRepository.RegionStockRow;
import com.mcode.report.material.MaterialDetailsRepository.StockBalanceRow;
import com.mcode.security.LoginRateLimiter;
import com.mcode.sms.OtpSmsDispatcher;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.servlet.http.Cookie;

/**
 * End-to-end tests of the login and the protection around it: REPORT_OTP from the real DDL
 * (database/report_otp.sql) and a copy of REP_ROLE_NEW, in H2 (Oracle mode).
 * The SMS dispatcher is mocked so the test can read the OTP that would have been sent.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles({"dev", "test"})
@ExtendWith(OutputCaptureExtension.class)
class AuthFlowIntegrationTest {

    private static final String NIC = "901234567V";
    private static final String STAFF_NIC = "881111111V";
    private static final String MOBILE_DB = "94771234567";
    /** REP_ROLE_NEW.EPF_NO holds the NIC, so the user id is the NIC. */
    private static final String USER_ID = NIC;
    private static final String ID_REGEX = "^[1-9][0-9]{0,18}$";
    private static final Instant START = Instant.parse("2026-11-26T03:00:00Z");

    @TestConfiguration
    static class ClockConfig {
        @Bean
        @Primary
        MutableClock testClock() {
            return new MutableClock(START, ZoneId.of("Asia/Colombo"));
        }
    }

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired MutableClock clock;
    @Autowired ObjectMapper json;
    @Autowired SessionService sessionService;
    @Autowired LoginRateLimiter loginRateLimiter;

    @MockitoBean OtpSmsDispatcher smsDispatcher;
    @MockitoBean MaterialDetailsRepository materialRepository;
    @MockitoSpyBean AuditLog audit;

    @BeforeEach
    void reset() {
        clock.set(START);
        sessionService.endAllSessions();
        loginRateLimiter.clear();
        jdbc.update("DELETE FROM REPORT_OTP");
        jdbc.update("DELETE FROM REP_ROLE_NEW");
        addUser(NIC, "USER", "EXT", MOBILE_DB);
        // An internal staff member in the same table (MIS user). Must never be able to log in here.
        addUser(STAFF_NIC, "USER", "DISCO1", "94711111111");
        clearInvocations(smsDispatcher, audit);
    }

    /** EPF_NO holds the user's NIC number. */
    private void addUser(String nic, String userType, String company, String mobile) {
        jdbc.update("INSERT INTO REP_ROLE_NEW (EPF_NO, ROLENAME, USERTYPE, MCOMPANY, MOBILE_NO) VALUES (?, ?, ?, ?, ?)",
                nic, "Test Supplier", userType, company, mobile);
    }

    // ------------------------------------------------------------------ helpers

    private static String nicBody(String nic) {
        return "{\"nic\":\"" + nic + "\"}";
    }

    private JsonNode requestOtp(String nic, String ip) throws Exception {
        MvcResult r = mvc.perform(post("/api/auth/otp/request").with(csrf()).with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON).content(nicBody(nic)))
                .andExpect(status().isOk())
                .andReturn();
        return json.readTree(r.getResponse().getContentAsString());
    }

    private JsonNode requestOtp() throws Exception {
        return requestOtp(NIC, "203.0.113.10");
    }

    private String lastSentOtp() {
        ArgumentCaptor<String> code = ArgumentCaptor.forClass(String.class);
        verify(smsDispatcher, org.mockito.Mockito.atLeastOnce()).sendOtp(eq(MOBILE_DB), code.capture(), any());
        List<String> all = code.getAllValues();
        return all.get(all.size() - 1);
    }

    private MvcResult verifyOtp(String challengeId, String code) throws Exception {
        return mvc.perform(post("/api/auth/otp/verify").with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"challengeId\":\"" + challengeId + "\",\"code\":\"" + code + "\"}"))
                .andReturn();
    }

    private Cookie login() throws Exception {
        String challengeId = requestOtp().get("challengeId").asText();
        MvcResult r = verifyOtp(challengeId, lastSentOtp());
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        return sessionCookie(r);
    }

    private static Cookie sessionCookie(MvcResult r) {
        Cookie c = r.getResponse().getCookie("MCODE_SESSION");
        assertThat(c).isNotNull();
        return new Cookie("MCODE_SESSION", c.getValue());
    }

    private static String wrong(String code) {
        return code.equals("000000") ? "111111" : "000000";
    }

    private void stubMaterial() {
        when(materialRepository.findMaterial("D0210")).thenReturn(Optional.of(
                new MaterialRow("D0210", "Conductor", "M", new BigDecimal("1234.50"))));
        when(materialRepository.stockByRegion("D0210")).thenReturn(List.of(new RegionStockRow("DISCO1", new BigDecimal("10"))));
        when(materialRepository.stockByProvince("D0210")).thenReturn(List.of(new ProvinceStockRow("NCP", new BigDecimal("10"))));
        when(materialRepository.stockBalances("D0210")).thenReturn(List.of(new StockBalanceRow(
                "DD1", "NCP", "430.00 - Store", "NEW", new BigDecimal("1234.50"), new BigDecimal("10"), BigDecimal.ZERO, "M")));
    }

    // ------------------------------------------------------------------ happy path

    @Test
    void fullFlow_login_viewReport_logout() throws Exception {
        stubMaterial();
        JsonNode otpResponse = requestOtp();
        assertThat(otpResponse.has("maskedMobile")).isFalse(); // never reveal the number on record
        assertThat(otpResponse.get("message").asText()).startsWith("If this NIC number is registered");
        assertThat(otpResponse.get("challengeId").isTextual()).isTrue(); // a string: JS numbers lose digits
        assertThat(otpResponse.get("challengeId").asText()).matches(ID_REGEX);

        MvcResult verified = verifyOtp(otpResponse.get("challengeId").asText(), lastSentOtp());
        assertThat(verified.getResponse().getStatus()).isEqualTo(200);
        String setCookie = String.join("\n", verified.getResponse().getHeaders("Set-Cookie"));
        assertThat(setCookie).contains("MCODE_SESSION=").contains("HttpOnly").contains("SameSite=Strict");
        Cookie session = sessionCookie(verified);

        mvc.perform(get("/api/auth/me").cookie(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(USER_ID))
                .andExpect(jsonPath("$.name").value("Test Supplier"))
                .andExpect(jsonPath("$.maskedMobile").value("077*****67"));

        mvc.perform(get("/api/reports/material-details/d0210").cookie(session))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$.material.matCd").value("D0210"))
                .andExpect(jsonPath("$.material.unitPrice").doesNotExist())
                .andExpect(jsonPath("$.unitPriceShown").value(false))
                .andExpect(jsonPath("$.regions[0].region").value("DD1"))
                .andExpect(jsonPath("$.balances[0].costCentre").value("430.00 - Store"));

        verify(audit).record(eq("REPORT_VIEW"), eq("SUCCESS"), eq(USER_ID), eq(MOBILE_DB), anyString(), eq("material-details D0210"));

        mvc.perform(post("/api/auth/logout").with(csrf()).cookie(session)).andExpect(status().isNoContent());
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
        verify(audit).record(eq("LOGOUT"), eq("SUCCESS"), eq(USER_ID), eq(MOBILE_DB), anyString(), isNull());
    }

    // ------------------------------------------------------------------ access control

    @Test
    void reportsAndMeRequireLogin() throws Exception {
        mvc.perform(get("/api/reports/material-details/D0210")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Please log in to continue."));
        mvc.perform(get("/api/reports/materials").param("q", "D02")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/auth/me").cookie(new Cookie("MCODE_SESSION", "x".repeat(43)))).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/auth/me").cookie(new Cookie("MCODE_SESSION", "' OR '1'='1"))).andExpect(status().isUnauthorized());
    }

    @Test
    void unknownPathsAreDenied() throws Exception {
        Cookie session = login();
        mvc.perform(get("/actuator/env").cookie(session)).andExpect(status().isForbidden());
        mvc.perform(get("/anything")).andExpect(status().isUnauthorized());
    }

    @Test
    void postWithoutCsrfIsRejected() throws Exception {
        mvc.perform(post("/api/auth/otp/request").contentType(MediaType.APPLICATION_JSON).content(nicBody(NIC)))
                .andExpect(status().isForbidden());
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void securityHeadersArePresent() throws Exception {
        mvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"));
    }

    // ------------------------------------------------------------------ who may log in (REP_ROLE_NEW)

    @Test
    void unknownNic_getsSameResponse_andNoSms() throws Exception {
        JsonNode known = requestOtp();
        JsonNode r = requestOtp("200011111111", "203.0.113.10");
        assertThat(r.get("challengeId").asText()).matches(ID_REGEX);
        assertThat(r.get("message").asText()).isEqualTo(known.get("message").asText());
        assertThat(names(r)).isEqualTo(names(known));
        verify(smsDispatcher, times(1)).sendOtp(anyString(), anyString(), any()); // only the known NIC
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM REPORT_OTP", Integer.class)).isEqualTo(1);
        // and its id cannot be used
        assertThat(verifyOtp(r.get("challengeId").asText(), "123456").getResponse().getStatus()).isEqualTo(401);
    }

    private static List<String> names(JsonNode node) {
        List<String> out = new java.util.ArrayList<>();
        node.fieldNames().forEachRemaining(out::add);
        return out;
    }

    @Test
    void internalStaffRow_cannotLogIn_evenWithValidNic() throws Exception {
        JsonNode r = requestOtp(STAFF_NIC, "203.0.113.10");
        assertThat(r.get("challengeId").asText()).matches(ID_REGEX); // same reply as everyone else
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void codeGoesToTheMobileOnRecord() throws Exception {
        requestOtp();
        verify(smsDispatcher).sendOtp(eq(MOBILE_DB), anyString(), any());
    }

    @Test
    void nicIsMatchedIgnoringCaseAndSpaces_oldFormatToo() throws Exception {
        jdbc.update("UPDATE REP_ROLE_NEW SET EPF_NO = '881234567v' WHERE EPF_NO = ?", USER_ID);
        String id = requestOtp(" 881234567V ", "203.0.113.10").get("challengeId").asText();
        assertThat(verifyOtp(id, lastSentOtp()).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void companyIsMatchedExactly_notByPrefixOrNull() throws Exception {
        jdbc.update("UPDATE REP_ROLE_NEW SET MCOMPANY = 'EXTOFF' WHERE EPF_NO = ?", USER_ID);
        requestOtp();
        jdbc.update("UPDATE REP_ROLE_NEW SET MCOMPANY = NULL WHERE EPF_NO = ?", USER_ID);
        clock.advance(Duration.ofSeconds(61));
        requestOtp();
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void onlyMcompanyCounts_notCompany() throws Exception {
        jdbc.update("UPDATE REP_ROLE_NEW SET MCOMPANY = 'DISCO1', COMPANY = 'EXTERNAL' WHERE EPF_NO = ?", USER_ID);
        requestOtp();
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void companyMatchIgnoresCaseAndSpaces() throws Exception {
        jdbc.update("UPDATE REP_ROLE_NEW SET MCOMPANY = ' Ext ' WHERE EPF_NO = ?", USER_ID);
        requestOtp();
        verify(smsDispatcher).sendOtp(eq(MOBILE_DB), anyString(), any());
    }

    @Test
    void mobileStoredInLocalFormat_canLogIn() throws Exception {
        jdbc.update("UPDATE REP_ROLE_NEW SET MOBILE_NO = '0771234567' WHERE EPF_NO = ?", USER_ID);
        String id = requestOtp().get("challengeId").asText();
        assertThat(verifyOtp(id, lastSentOtp()).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void sameUserWithSeveralRows_isOneUser() throws Exception {
        addUser(NIC, "VIEWER", "EXT", "0771234567");
        String id = requestOtp().get("challengeId").asText();
        assertThat(verifyOtp(id, lastSentOtp()).getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void nicStoredTwiceWithDifferentCase_getsNoSms() throws Exception {
        addUser("901234567v", "USER", "EXT", "94770000001");
        requestOtp();
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void differentMobilesOnOneUsersRows_getsNoSms() throws Exception {
        addUser(NIC, "VIEWER", "EXT", "94770000001");
        requestOtp();
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void invalidOrMissingMobileOnRecord_getsNoSms() throws Exception {
        jdbc.update("UPDATE REP_ROLE_NEW SET MOBILE_NO = '0112345678' WHERE EPF_NO = ?", USER_ID);
        requestOtp();
        jdbc.update("UPDATE REP_ROLE_NEW SET MOBILE_NO = NULL WHERE EPF_NO = ?", USER_ID);
        clock.advance(Duration.ofSeconds(61));
        requestOtp();
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void staffRowWithSameNic_isIgnored() throws Exception {
        addUser(NIC, "STAFF", "DISCO2", "94770000002");
        String id = requestOtp().get("challengeId").asText();
        MvcResult r = verifyOtp(id, lastSentOtp());
        assertThat(r.getResponse().getStatus()).isEqualTo(200);
        assertThat(r.getResponse().getContentAsString()).contains(USER_ID);
    }

    @Test
    void appNeverWritesToUserTable() throws Exception {
        String before = jdbc.queryForList("SELECT * FROM REP_ROLE_NEW ORDER BY EPF_NO, USERTYPE").toString();
        Cookie session = login();
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isOk());
        mvc.perform(post("/api/auth/logout").with(csrf()).cookie(session)).andExpect(status().isNoContent());
        assertThat(jdbc.queryForList("SELECT * FROM REP_ROLE_NEW ORDER BY EPF_NO, USERTYPE").toString()).isEqualTo(before);
    }

    // ------------------------------------------------------------------ OTP request

    @Test
    void invalidNicFormat_isRejected() throws Exception {
        for (String bad : new String[] {"12345", "1990123456789", "90123456Z", "0771234567", "' OR '1'='1"}) {
            mvc.perform(post("/api/auth/otp/request").with(csrf()).contentType(MediaType.APPLICATION_JSON).content(nicBody(bad)))
                    .andExpect(status().isBadRequest());
        }
        verify(smsDispatcher, never()).sendOtp(anyString(), anyString(), any());
    }

    @Test
    void reportOtpRow_holdsHmacNotCode() throws Exception {
        String id = requestOtp().get("challengeId").asText();
        String code = lastSentOtp();
        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM REPORT_OTP");
        assertThat(row.get("ID").toString()).isEqualTo(id);
        assertThat((String) row.get("OTP_CODE")).hasSize(64).doesNotContain(code);
        assertThat(row.get("TELNO")).isEqualTo(MOBILE_DB);
        assertThat(row.get("EPFNO")).isEqualTo(USER_ID);
        assertThat(row.get("REQUEST_IP")).isEqualTo("203.0.113.10");
        assertThat(((Number) row.get("IS_USED")).intValue()).isEqualTo(AuthRepository.PENDING);
        assertThat(((Number) row.get("NO_OF_ATTEND")).intValue()).isZero();
    }

    @Test
    void resendCooldown_thenNewCodeReplacesOldOne() throws Exception {
        String firstId = requestOtp().get("challengeId").asText();
        String firstCode = lastSentOtp();

        mvc.perform(post("/api/auth/otp/request").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                        .content(nicBody(NIC)))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));

        clock.advance(Duration.ofSeconds(61));
        String secondId = requestOtp().get("challengeId").asText();
        String secondCode = lastSentOtp();

        assertThat(verifyOtp(firstId, firstCode).getResponse().getStatus()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT IS_USED FROM REPORT_OTP WHERE ID = ?", Integer.class, Long.parseLong(firstId)))
                .isEqualTo(AuthRepository.REPLACED);
        assertThat(verifyOtp(secondId, secondCode).getResponse().getStatus()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT IS_USED FROM REPORT_OTP WHERE ID = ?", Integer.class, Long.parseLong(secondId)))
                .isEqualTo(AuthRepository.USED);
    }

    @Test
    void cooldownAppliesToUnknownNicsToo() throws Exception {
        requestOtp("200011111111", "203.0.113.10");
        mvc.perform(post("/api/auth/otp/request").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                        .content(nicBody("200011111111")))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void maxCodesPerMobilePerHour() throws Exception {
        for (int i = 0; i < 5; i++) {
            requestOtp();
            clock.advance(Duration.ofSeconds(61));
        }
        mvc.perform(post("/api/auth/otp/request").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                        .content(nicBody(NIC)))
                .andExpect(status().isTooManyRequests());
        verify(smsDispatcher, times(5)).sendOtp(eq(MOBILE_DB), anyString(), any());
        clock.advance(Duration.ofHours(1));
        requestOtp(); // allowed again an hour later
    }

    @Test
    void maxRequestsPerIpPerHour_andSpoofedForwardedForIsIgnored() throws Exception {
        for (int i = 0; i < 20; i++) {
            String nic = String.format("2000000000%02d", i);
            mvc.perform(post("/api/auth/otp/request").with(csrf())
                            .header("X-Forwarded-For", "198.51.100." + i)
                            .contentType(MediaType.APPLICATION_JSON).content(nicBody(nic)))
                    .andExpect(status().isOk());
        }
        mvc.perform(post("/api/auth/otp/request").with(csrf())
                        .header("X-Forwarded-For", "198.51.100.200")
                        .contentType(MediaType.APPLICATION_JSON).content(nicBody("200000000099")))
                .andExpect(status().isTooManyRequests());
    }

    // ------------------------------------------------------------------ OTP verify

    @Test
    void wrongCode_fiveTimes_locksCode_evenForCorrectCode() throws Exception {
        String id = requestOtp().get("challengeId").asText();
        String code = lastSentOtp();
        for (int i = 4; i >= 1; i--) {
            MvcResult r = verifyOtp(id, wrong(code));
            assertThat(r.getResponse().getStatus()).isEqualTo(401);
            assertThat(r.getResponse().getContentAsString()).contains(i + (i == 1 ? " attempt" : " attempts") + " left");
        }
        MvcResult fifth = verifyOtp(id, wrong(code));
        assertThat(fifth.getResponse().getContentAsString()).contains("no attempts are left");
        assertThat(verifyOtp(id, code).getResponse().getStatus()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT IS_USED FROM REPORT_OTP", Integer.class)).isEqualTo(AuthRepository.LOCKED);
        assertThat(jdbc.queryForObject("SELECT NO_OF_ATTEND FROM REPORT_OTP", Integer.class)).isEqualTo(5);
    }

    @Test
    void tooManyFailedCodesFromOneIp_isBlocked() throws Exception {
        for (int i = 0; i < 30; i++) {
            assertThat(verifyOtp("123456789", "123456").getResponse().getStatus()).isEqualTo(401);
        }
        assertThat(verifyOtp("123456789", "123456").getResponse().getStatus()).isEqualTo(429);
    }

    @Test
    void expiredCode_isRejected() throws Exception {
        String id = requestOtp().get("challengeId").asText();
        String code = lastSentOtp();
        clock.advance(Duration.ofMinutes(5).plusSeconds(1));
        assertThat(verifyOtp(id, code).getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void codeIsSingleUse() throws Exception {
        String id = requestOtp().get("challengeId").asText();
        String code = lastSentOtp();
        assertThat(verifyOtp(id, code).getResponse().getStatus()).isEqualTo(200);
        assertThat(verifyOtp(id, code).getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void userRemovedAfterCodeSent_cannotLogIn() throws Exception {
        String id = requestOtp().get("challengeId").asText();
        String code = lastSentOtp();
        jdbc.update("UPDATE REP_ROLE_NEW SET MCOMPANY = 'EXTOFF' WHERE EPF_NO = ?", USER_ID);
        assertThat(verifyOtp(id, code).getResponse().getStatus()).isEqualTo(401);
        assertThat(sessionService.activeSessionCount()).isZero();
    }

    @Test
    void malformedVerifyInput_isRejected() throws Exception {
        assertThat(verifyOtp("not-a-number", "123456").getResponse().getStatus()).isEqualTo(401);
        assertThat(verifyOtp("9999999999999999999", "123456").getResponse().getStatus()).isEqualTo(401); // > Long.MAX
        assertThat(verifyOtp("-5", "123456").getResponse().getStatus()).isEqualTo(401);
        String id = requestOtp().get("challengeId").asText();
        assertThat(verifyOtp(id, "12ab56").getResponse().getStatus()).isEqualTo(401);
    }

    // ------------------------------------------------------------------ sessions (in memory)

    @Test
    void idleTimeout_15Minutes_endsSession() throws Exception {
        Cookie session = login();
        clock.advance(Duration.ofMinutes(14));
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isOk());
        clock.advance(Duration.ofMinutes(15));
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
    }

    @Test
    void absoluteTimeout_endsSession_evenWhenActive() throws Exception {
        Cookie session = login();
        for (int i = 0; i < 34; i++) { // 34 x 14 min = 7 h 56 min
            clock.advance(Duration.ofMinutes(14));
            mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isOk());
        }
        clock.advance(Duration.ofMinutes(14)); // 8 h 10 min after login, never idle for 15 minutes
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
    }

    @Test
    void removingUserRow_endsExistingSession() throws Exception {
        Cookie session = login();
        jdbc.update("DELETE FROM REP_ROLE_NEW WHERE EPF_NO = ?", USER_ID);
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
        assertThat(sessionService.activeSessionCount()).isZero();
    }

    @Test
    void changingCompany_endsExistingSession() throws Exception {
        Cookie session = login();
        jdbc.update("UPDATE REP_ROLE_NEW SET MCOMPANY = 'EXTOFF' WHERE EPF_NO = ?", USER_ID);
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
    }

    @Test
    void changingMobileNumber_endsExistingSession() throws Exception {
        Cookie session = login();
        jdbc.update("UPDATE REP_ROLE_NEW SET MOBILE_NO = '94770000000' WHERE EPF_NO = ?", USER_ID);
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
    }

    @Test
    void changingNic_endsExistingSession() throws Exception {
        Cookie session = login();
        jdbc.update("UPDATE REP_ROLE_NEW SET EPF_NO = '991234567V' WHERE EPF_NO = ?", USER_ID);
        mvc.perform(get("/api/auth/me").cookie(session)).andExpect(status().isUnauthorized());
    }

    @Test
    void newLogin_endsPreviousSession() throws Exception {
        Cookie first = login();
        clock.advance(Duration.ofSeconds(61));
        Cookie second = login();
        mvc.perform(get("/api/auth/me").cookie(first)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/auth/me").cookie(second)).andExpect(status().isOk());
    }

    @Test
    void expiredSessions_areEvictedFromMemory() throws Exception {
        login();
        assertThat(sessionService.activeSessionCount()).isEqualTo(1);
        clock.advance(Duration.ofMinutes(16));
        sessionService.evictExpired();
        assertThat(sessionService.activeSessionCount()).isZero();
    }

    // ------------------------------------------------------------------ audit log (server log, not database)

    @Test
    void auditLog_recordsLogin_withoutCodeTokenOrFullMobile(CapturedOutput output) throws Exception {
        String id = requestOtp().get("challengeId").asText();
        String code = lastSentOtp();
        String token = sessionCookie(verifyOtp(id, code)).getValue();

        assertThat(output.getOut())
                .contains("event=OTP_REQUEST outcome=SENT user=" + USER_ID + " mobile=9477*****67 ip=203.0.113.10")
                .contains("event=OTP_VERIFY outcome=SUCCESS user=" + USER_ID)
                .contains("nic 9012****7V")
                .doesNotContain(token)
                .doesNotContain(MOBILE_DB)
                .doesNotContain("\"" + code + "\"")
                .doesNotContain(" " + code + " ");
    }

    // ------------------------------------------------------------------ report input and errors

    @Test
    void invalidMaterialCode_isRejectedBeforeAnyQuery() throws Exception {
        Cookie session = login();
        mvc.perform(get("/api/reports/material-details/{c}", "D0210' OR '1'='1").cookie(session))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/api/reports/materials").param("q", "%").cookie(session)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/reports/materials").param("size", "51").cookie(session)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/reports/materials").param("page", "-1").cookie(session)).andExpect(status().isBadRequest());
        mvc.perform(get("/api/reports/materials").param("page", "abc").cookie(session)).andExpect(status().isBadRequest());
        verify(materialRepository, never()).findMaterial(anyString());
    }

    @Test
    void searchEscapesLikeWildcards() throws Exception {
        Cookie session = login();
        when(materialRepository.count("AB\\_C%", "%AB\\_C%")).thenReturn(1);
        mvc.perform(get("/api/reports/materials").param("q", "ab_c").cookie(session)).andExpect(status().isOk());
        verify(materialRepository).page("AB\\_C%", "%AB\\_C%", 0, 25);
    }

    @Test
    void materialList_withoutText_listsEverything_onePageAtATime() throws Exception {
        Cookie session = login();
        when(materialRepository.count("%", "%%")).thenReturn(60);
        when(materialRepository.page("%", "%%", 50, 25)).thenReturn(List.of(new MaterialRow("D0210", "Conductor", "M", BigDecimal.TEN)));
        mvc.perform(get("/api/reports/materials").param("page", "2").cookie(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(60))
                .andExpect(jsonPath("$.page").value(2))
                .andExpect(jsonPath("$.size").value(25))
                .andExpect(jsonPath("$.items[0].matCd").value("D0210"))
                .andExpect(jsonPath("$.items[0].unitPrice").doesNotExist());
        // a page past the end does not query rows
        mvc.perform(get("/api/reports/materials").param("page", "3").cookie(session))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items").isEmpty());
        verify(materialRepository, never()).page("%", "%%", 75, 25);
    }

    @Test
    void unknownMaterial_returns404() throws Exception {
        Cookie session = login();
        when(materialRepository.findMaterial("X999")).thenReturn(Optional.empty());
        mvc.perform(get("/api/reports/material-details/X999").cookie(session)).andExpect(status().isNotFound());
    }

    @Test
    void databaseErrors_doNotLeakDetails() throws Exception {
        Cookie session = login();
        when(materialRepository.findMaterial("D0210")).thenThrow(new QueryTimeoutException("ORA-01013: user requested cancel on INMATM"));
        MvcResult r = mvc.perform(get("/api/reports/material-details/D0210").cookie(session))
                .andExpect(status().isInternalServerError()).andReturn();
        assertThat(r.getResponse().getContentAsString()).doesNotContain("ORA-").doesNotContain("INMATM");
    }
}
