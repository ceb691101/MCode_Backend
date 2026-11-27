package com.mcode.report.material;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

/**
 * Runs the real report SQL (not a mock) on H2 in Oracle mode with the demo material data.
 * Catches SQL the production database cannot run, e.g. FETCH FIRST on Oracle 11g.
 */
class MaterialDetailsRepositoryTest {

    private static MaterialDetailsRepository repository;

    @BeforeAll
    static void setUp() {
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:materials_" + System.nanoTime() + ";MODE=Oracle;DB_CLOSE_DELAY=-1", "sa", "");
        new ResourceDatabasePopulator(new ClassPathResource("test-rep-role-new.sql"),
                new ClassPathResource("demo-materials.sql"), new ClassPathResource("demo-data.sql")).execute(ds);
        repository = new MaterialDetailsRepository(new NamedParameterJdbcTemplate(ds));
    }

    @Test
    void page_listsAll_sortedByCode_inPages() {
        // Demo materials with status 2 or 3 (as MIS): A0100005, D0210001, D0210002, X9999999
        assertThat(repository.count("%", "%%")).isEqualTo(4);
        assertThat(repository.page("%", "%%", 0, 2)).extracting(MaterialDetailsRepository.MaterialRow::matCd)
                .containsExactly("A0100005", "D0210001");
        assertThat(repository.page("%", "%%", 2, 2)).extracting(MaterialDetailsRepository.MaterialRow::matCd)
                .containsExactly("D0210002", "X9999999");
        assertThat(repository.page("%", "%%", 4, 2)).isEmpty();
    }

    @Test
    void page_filtersByCodePrefixOrName() {
        assertThat(repository.count("D0%", "%D0%")).isEqualTo(2);
        List<MaterialDetailsRepository.MaterialRow> byName = repository.page("CONDUCTOR%", "%CONDUCTOR%", 0, 25);
        assertThat(byName).hasSize(2);
        assertThat(repository.page("POLE%", "%POLE%", 0, 25)).extracting(MaterialDetailsRepository.MaterialRow::matCd)
                .containsExactly("A0100005");
    }

    @Test
    void likeWildcardsAreMatchedLiterally() {
        assertThat(repository.count("\\_%", "%\\_%")).isZero();
    }

    @Test
    void reportQueries_run() {
        assertThat(repository.findMaterial("D0210001")).isPresent();
        assertThat(repository.stockByRegion("D0210001")).isNotEmpty();
        assertThat(repository.stockByProvince("D0210001")).isNotEmpty();
        assertThat(repository.stockBalances("D0210001")).isNotEmpty();
    }
}
