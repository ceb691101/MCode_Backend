package com.mcode.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Report settings (prefix {@code mcode.reports}).
 *
 * @param showUnitPrice       whether the material details report includes unit price.
 *                            Off by default until the business confirms external users may see prices.
 * @param queryTimeoutSeconds maximum time a single report query may run
 * @param maxRows             safety cap on rows returned by a single report query
 */
@ConfigurationProperties(prefix = "mcode.reports")
public record ReportProperties(boolean showUnitPrice, int queryTimeoutSeconds, int maxRows) {

    public ReportProperties {
        if (queryTimeoutSeconds < 1 || queryTimeoutSeconds > 120) {
            throw new IllegalStateException("mcode.reports.query-timeout-seconds must be 1 to 120.");
        }
        if (maxRows < 1) {
            throw new IllegalStateException("mcode.reports.max-rows must be at least 1.");
        }
    }
}
