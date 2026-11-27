package com.mcode.report.material;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import com.mcode.config.DataSourceConfig;

/**
 * Material details SQL, ported from MIS (MISReports_API_Core/DAL/Inventory/MaterialRepository.cs)
 * with the same logic. Runs on the read-only reporting connection. All values are bind parameters.
 */
@Repository
public class MaterialDetailsRepository {

    private final NamedParameterJdbcTemplate jdbc;

    public MaterialDetailsRepository(@Qualifier(DataSourceConfig.REPORT) NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record MaterialRow(String matCd, String matNm, String uom, BigDecimal unitPrice) {
    }

    public record RegionStockRow(String region, BigDecimal qtyOnHand) {
    }

    public record ProvinceStockRow(String province, BigDecimal qtyOnHand) {
    }

    public record StockBalanceRow(String region, String province, String costCentre, String gradeCd,
                                  BigDecimal unitPrice, BigDecimal qtyOnHand, BigDecimal reorderQty, String uomCd) {
    }

    private static final String MATCH = """
              FROM inmatm
             WHERE status IN (2, 3)
               AND (UPPER(mat_cd) LIKE :codePrefix ESCAPE '\\' OR UPPER(mat_nm) LIKE :namePart ESCAPE '\\')""";

    /**
     * One page of active materials whose code starts with, or name contains, the text, sorted by code.
     * {@code codePrefix} and {@code namePart} must already be LIKE-escaped ("%" for both lists everything).
     * Paged with ROWNUM, which works on Oracle 11g (FETCH FIRST / OFFSET need 12c).
     */
    public List<MaterialRow> page(String codePrefix, String namePart, int offset, int size) {
        return jdbc.query("""
                SELECT mat_cd, mat_nm, maj_uom, unit_price FROM (
                    SELECT a.*, ROWNUM AS rn FROM (
                        SELECT TRIM(mat_cd) AS mat_cd, TRIM(mat_nm) AS mat_nm, TRIM(maj_uom) AS maj_uom, unit_price
                """ + MATCH + """

                         ORDER BY mat_cd) a
                     WHERE ROWNUM <= :lastRow)
                 WHERE rn > :offset""",
                Map.of("codePrefix", codePrefix, "namePart", namePart, "lastRow", offset + size, "offset", offset),
                (rs, i) -> new MaterialRow(rs.getString("mat_cd"), rs.getString("mat_nm"), rs.getString("maj_uom"), rs.getBigDecimal("unit_price")));
    }

    /** How many materials {@link #page} can return in total for the same filter. */
    public int count(String codePrefix, String namePart) {
        Integer n = jdbc.queryForObject("SELECT COUNT(*)" + MATCH, Map.of("codePrefix", codePrefix, "namePart", namePart), Integer.class);
        return n == null ? 0 : n;
    }

    public Optional<MaterialRow> findMaterial(String matCd) {
        List<MaterialRow> rows = jdbc.query("""
                SELECT TRIM(mat_cd) AS mat_cd, TRIM(mat_nm) AS mat_nm, TRIM(maj_uom) AS maj_uom, unit_price
                  FROM inmatm
                 WHERE UPPER(TRIM(mat_cd)) = :matCd""",
                Map.of("matCd", matCd),
                (rs, i) -> new MaterialRow(rs.getString("mat_cd"), rs.getString("mat_nm"), rs.getString("maj_uom"), rs.getBigDecimal("unit_price")));
        return rows.stream().findFirst();
    }

    /** MIS: GetMaterialStocksByMatCd - quantity on hand per distribution division (DISCO1..4). */
    public List<RegionStockRow> stockByRegion(String matCd) {
        return jdbc.query("""
                SELECT (CASE WHEN c.lvl_no = 60 THEN c.parent_id ELSE c.Grp_comp END) AS region,
                       SUM(i.qty_on_hand) AS qty_on_hand
                  FROM inwrhmtm i
                  JOIN gldeptm d ON i.dept_id = d.dept_id
                  JOIN glcompm c ON d.comp_id = c.comp_id
                 WHERE UPPER(TRIM(i.mat_cd)) = :matCd
                   AND i.status = 2
                   AND (c.parent_id LIKE 'DISCO%' OR c.Grp_comp LIKE 'DISCO%' OR c.comp_id LIKE 'DISCO%')
                 GROUP BY (CASE WHEN c.lvl_no = 60 THEN c.parent_id ELSE c.Grp_comp END)
                 ORDER BY 1""",
                Map.of("matCd", matCd),
                (rs, i) -> new RegionStockRow(trim(rs.getString("region")), zeroIfNull(rs.getBigDecimal("qty_on_hand"))));
    }

    /** MIS: GetMaterialStocksByMatCdProvinceWise - quantity on hand per province. */
    public List<ProvinceStockRow> stockByProvince(String matCd) {
        return jdbc.query("""
                SELECT (CASE WHEN c.lvl_no = 60 THEN c.comp_id ELSE c.parent_id END) AS province,
                       SUM(i.qty_on_hand) AS qty_on_hand
                  FROM inwrhmtm i
                  JOIN gldeptm d ON i.dept_id = d.dept_id
                  JOIN glcompm c ON d.comp_id = c.comp_id
                 WHERE UPPER(TRIM(i.mat_cd)) = :matCd
                   AND i.status = 2
                   AND (c.parent_id LIKE 'DISCO%' OR c.Grp_comp LIKE 'DISCO%' OR c.comp_id LIKE 'DISCO%')
                 GROUP BY (CASE WHEN c.lvl_no = 60 THEN c.comp_id ELSE c.parent_id END)
                 ORDER BY 1""",
                Map.of("matCd", matCd),
                (rs, i) -> new ProvinceStockRow(trim(rs.getString("province")), zeroIfNull(rs.getBigDecimal("qty_on_hand"))));
    }

    /** MIS: GetMaterialStockBalances - non-zero stock per cost centre and grade. */
    public List<StockBalanceRow> stockBalances(String matCd) {
        return jdbc.query("""
                SELECT T1.MAT_CD,
                       (SELECT CASE WHEN lvl_no = 60 THEN 'DD' || SUBSTR(parent_id, 6, 1)
                                    ELSE 'DD' || SUBSTR(Grp_comp, 6, 1) END
                          FROM glcompm
                         WHERE comp_id IN (SELECT comp_id FROM gldeptm WHERE dept_id = T1.dept_id)) AS region,
                       (SELECT CASE WHEN lvl_no = 60 THEN comp_id ELSE parent_id END
                          FROM glcompm
                         WHERE comp_id IN (SELECT comp_id FROM gldeptm WHERE dept_id = T1.dept_id)) AS province,
                       (T1.dept_id || ' - ' || (SELECT dept_nm FROM gldeptm WHERE dept_id = T1.dept_id)) AS dept_id,
                       T2.MAT_NM,
                       T1.GRADE_CD,
                       T2.unit_price,
                       SUM(T1.QTY_ON_HAND) AS QTY_ON_HAND,
                       T3.reord_qty AS reorder_qty,
                       T1.UOM_CD
                  FROM INMATM T2,
                       (INWRHMTM T1
                        LEFT OUTER JOIN inwhmtdm T3 ON T1.dept_id = T3.dept_id
                                                   AND T1.wrh_cd = T3.wrh_cd
                                                   AND T1.mat_cd = T3.mat_cd
                                                   AND T1.grade_cd = T3.grade_cd)
                 WHERE T2.MAT_CD = T1.MAT_CD
                   AND T1.dept_id IN (SELECT dept_id FROM gldeptm
                                       WHERE comp_id IN (SELECT comp_id FROM glcompm
                                                          WHERE status = 2
                                                            AND (parent_id LIKE 'DISCO%' OR Grp_comp LIKE 'DISCO%' OR comp_id LIKE 'DISCO%')))
                   AND UPPER(TRIM(T1.mat_cd)) = :matCd
                   AND T1.status = 2
                   AND T1.QTY_ON_HAND <> 0
                 GROUP BY T1.MAT_CD, T2.MAT_NM, T1.GRADE_CD, T1.UOM_CD, T1.dept_id, T2.unit_price, T3.reord_qty
                 ORDER BY 1, 2, 3, 4, T1.GRADE_CD""",
                Map.of("matCd", matCd),
                (rs, i) -> new StockBalanceRow(
                        trim(rs.getString("region")),
                        trim(rs.getString("province")),
                        trim(rs.getString("dept_id")),
                        trim(rs.getString("GRADE_CD")),
                        rs.getBigDecimal("unit_price"),
                        zeroIfNull(rs.getBigDecimal("QTY_ON_HAND")),
                        zeroIfNull(rs.getBigDecimal("reorder_qty")),
                        trim(rs.getString("UOM_CD"))));
    }

    private static String trim(String s) {
        return s == null ? null : s.trim();
    }

    private static BigDecimal zeroIfNull(BigDecimal v) {
        return v == null ? BigDecimal.ZERO : v;
    }
}
