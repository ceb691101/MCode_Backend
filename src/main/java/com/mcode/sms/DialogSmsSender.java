package com.mcode.sms;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import com.mcode.auth.MobileNumber;
import com.mcode.config.SmsProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Dialog "rich communication" SMS gateway, same API and account type as CBRS.
 * <p>
 * Differences from CBRS on purpose:
 * <ul>
 *   <li>TLS certificates are verified (CBRS installed a trust-all manager, which allows interception).</li>
 *   <li>Credentials come from configuration, not source code.</li>
 *   <li>The JSON body is built with Jackson, not string concatenation.</li>
 *   <li>Neither the message text nor the gateway response body is logged.</li>
 * </ul>
 */
@Component
@ConditionalOnProperty(name = "mcode.sms.mode", havingValue = "DIALOG")
public class DialogSmsSender implements SmsSender {

    private static final Logger log = LoggerFactory.getLogger(DialogSmsSender.class);
    private static final DateTimeFormatter CREATED_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss");

    private final SmsProperties.Dialog config;
    private final ObjectMapper objectMapper;
    private final Clock clock;
    private final HttpClient httpClient;

    public DialogSmsSender(SmsProperties properties, ObjectMapper objectMapper, Clock clock) {
        this.config = properties.dialog();
        this.objectMapper = objectMapper;
        this.clock = clock;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(config.timeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public boolean send(String mobileNo, String text) {
        try {
            String body = objectMapper.writeValueAsString(Map.of("messages", List.of(Map.of(
                    "clientRef", config.clientRef(),
                    "number", mobileNo,
                    "mask", config.mask(),
                    "text", text,
                    "campaignName", config.campaignName()))));

            HttpRequest request = HttpRequest.newBuilder(config.url())
                    .timeout(config.timeout())
                    .header("Content-Type", "application/json")
                    .header("USER", config.user())
                    .header("DIGEST", config.digest())
                    .header("CREATED", LocalDateTime.now(clock).format(CREATED_FORMAT))
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();

            HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
            boolean ok = response.statusCode() >= 200 && response.statusCode() < 300;
            if (!ok) {
                log.warn("SMS gateway returned HTTP {} for {}", response.statusCode(), MobileNumber.mask(mobileNo));
            }
            return ok;
        } catch (JsonProcessingException e) {
            log.error("Could not build SMS request for {}", MobileNumber.mask(mobileNo));
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("SMS sending interrupted for {}", MobileNumber.mask(mobileNo));
            return false;
        } catch (Exception e) {
            log.warn("SMS gateway call failed for {}: {}", MobileNumber.mask(mobileNo), e.getClass().getSimpleName());
            return false;
        }
    }
}
