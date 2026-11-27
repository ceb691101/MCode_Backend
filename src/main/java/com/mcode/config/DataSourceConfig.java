package com.mcode.config;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.jdbc.DataSourceBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.lookup.DataSourceLookupFailureException;
import org.springframework.jdbc.datasource.lookup.JndiDataSourceLookup;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Two named database connections, both looked up from WildFly (JNDI). By default both are the
 * existing {@code java:/HQOracle} datasource:
 * <ul>
 *   <li><b>auth</b> - REP_ROLE_NEW (read only) and REPORT_OTP.</li>
 *   <li><b>report</b> - material tables, SELECT only. Kept as its own connection so it can be moved
 *       to a read-only database account later by changing one setting.</li>
 * </ul>
 * <p>
 * If a JNDI name is blank, a direct JDBC URL is used instead (automated tests only).
 */
@Configuration
public class DataSourceConfig {

    public static final String AUTH = "auth";
    public static final String REPORT = "report";

    @Bean
    @ConfigurationProperties(prefix = "mcode.datasource.auth")
    public DataSourceSettings authDataSourceSettings() {
        return new DataSourceSettings();
    }

    @Bean
    @ConfigurationProperties(prefix = "mcode.datasource.report")
    public DataSourceSettings reportDataSourceSettings() {
        return new DataSourceSettings();
    }

    @Bean
    @Primary
    @Qualifier(AUTH)
    public DataSource authDataSource(@Qualifier("authDataSourceSettings") DataSourceSettings settings) {
        return settings.create(AUTH);
    }

    @Bean
    @Qualifier(REPORT)
    public DataSource reportDataSource(@Qualifier("reportDataSourceSettings") DataSourceSettings settings) {
        return settings.create(REPORT);
    }

    @Bean
    @Primary
    public PlatformTransactionManager authTransactionManager(@Qualifier(AUTH) DataSource dataSource) {
        return new DataSourceTransactionManager(dataSource);
    }

    @Bean
    public TransactionTemplate authTransactionTemplate(PlatformTransactionManager authTransactionManager) {
        return new TransactionTemplate(authTransactionManager);
    }

    @Bean
    @Primary
    @Qualifier(AUTH)
    public JdbcTemplate authJdbcTemplate(@Qualifier(AUTH) DataSource dataSource) {
        JdbcTemplate template = new JdbcTemplate(dataSource);
        template.setQueryTimeout(10);
        return template;
    }

    @Bean
    @Qualifier(REPORT)
    public NamedParameterJdbcTemplate reportJdbcTemplate(@Qualifier(REPORT) DataSource dataSource, ReportProperties reports) {
        JdbcTemplate template = new JdbcTemplate(dataSource);
        template.setQueryTimeout(reports.queryTimeoutSeconds());
        template.setMaxRows(reports.maxRows());
        template.setFetchSize(500);
        return new NamedParameterJdbcTemplate(template);
    }

    /** Connection settings for one data source: a JNDI name, or a direct URL for tests. */
    public static class DataSourceSettings {
        private String jndiName;
        private String url;
        private String username;
        private String password;
        private String driverClassName;

        DataSource create(String name) {
            if (jndiName != null && !jndiName.isBlank()) {
                JndiDataSourceLookup lookup = new JndiDataSourceLookup();
                lookup.setResourceRef(false);
                try {
                    return lookup.getDataSource(jndiName.trim());
                } catch (DataSourceLookupFailureException e) {
                    throw new IllegalStateException("WildFly has no datasource named '" + jndiName.trim() + "' (needed for the "
                            + name + " connection). Create it with wildfly/mcode-datasources.cli - see README section 2.", e);
                }
            }
            if (url == null || url.isBlank()) {
                throw new IllegalStateException("mcode.datasource." + name + ": set jndi-name (WildFly) or url.");
            }
            DataSourceBuilder<?> builder = DataSourceBuilder.create().url(url).username(username).password(password);
            if (driverClassName != null && !driverClassName.isBlank()) {
                builder.driverClassName(driverClassName);
            }
            return builder.build();
        }

        public String getJndiName() { return jndiName; }
        public void setJndiName(String jndiName) { this.jndiName = jndiName; }
        public String getUrl() { return url; }
        public void setUrl(String url) { this.url = url; }
        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getDriverClassName() { return driverClassName; }
        public void setDriverClassName(String driverClassName) { this.driverClassName = driverClassName; }
    }
}
