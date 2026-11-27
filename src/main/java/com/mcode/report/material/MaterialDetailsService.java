package com.mcode.report.material;

import java.math.BigDecimal;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import com.mcode.common.ApiException;
import com.mcode.config.ReportProperties;

/** Builds the material details report from the three MIS queries, in one response. */
@Service
public class MaterialDetailsService {

    /** Material codes: letters, digits and a few separators, up to 30 characters. */
    private static final Pattern MAT_CD = Pattern.compile("^[A-Z0-9][A-Z0-9._/-]{0,29}$");
    /** Search text: letters, digits, spaces and common punctuation in material names. */
    private static final Pattern SEARCH = Pattern.compile("^[A-Za-z0-9 ._/,()&+-]{0,40}$");
    public static final int MAX_PAGE_SIZE = 50;
    private static final int MAX_PAGE = 10_000;

    private final MaterialDetailsRepository repository;
    private final ReportProperties properties;
    private final Clock clock;

    public MaterialDetailsService(MaterialDetailsRepository repository, ReportProperties properties, Clock clock) {
        this.repository = repository;
        this.properties = properties;
        this.clock = clock;
    }

    public record MaterialSummary(String matCd, String matNm, String uom) {
    }

    public record MaterialPage(List<MaterialSummary> items, int page, int size, int total) {
    }

    public record Material(String matCd, String matNm, String uom, BigDecimal unitPrice) {
    }

    public record RegionStock(String region, BigDecimal qtyOnHand) {
    }

    public record ProvinceStock(String province, BigDecimal qtyOnHand) {
    }

    public record StockBalance(String region, String province, String costCentre, String gradeCd,
                               BigDecimal unitPrice, BigDecimal qtyOnHand, BigDecimal reorderQty, String uom) {
    }

    public record MaterialDetailsReport(Material material, boolean unitPriceShown, List<RegionStock> regions,
                                        List<ProvinceStock> provinces, List<StockBalance> balances, Instant generatedAt) {
    }

    /**
     * A page of materials, sorted by code. With no text, all active materials; otherwise those whose
     * code starts with, or name contains, the text.
     */
    public MaterialPage list(String text, int page, int size) {
        String q = text == null ? "" : text.trim();
        if (!SEARCH.matcher(q).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Search with letters, numbers, spaces and . _ / , ( ) & + - only (up to 40 characters).");
        }
        if (page < 0 || page > MAX_PAGE || size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "That page of the list is not available.");
        }
        String escaped = escapeLike(q.toUpperCase(Locale.ROOT));
        String codePrefix = escaped + "%";
        String namePart = "%" + escaped + "%";
        int total = repository.count(codePrefix, namePart);
        List<MaterialSummary> items = total == 0 || page * size >= total ? List.of()
                : repository.page(codePrefix, namePart, page * size, size).stream()
                        .map(r -> new MaterialSummary(r.matCd(), r.matNm(), r.uom()))
                        .toList();
        return new MaterialPage(items, page, size, total);
    }

    public MaterialDetailsReport getReport(String rawMatCd) {
        String matCd = normaliseMatCd(rawMatCd);
        MaterialDetailsRepository.MaterialRow m = repository.findMaterial(matCd)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "No material was found with code " + matCd + "."));

        boolean showPrice = properties.showUnitPrice();
        List<RegionStock> regions = repository.stockByRegion(matCd).stream()
                .map(r -> new RegionStock(regionCode(r.region()), r.qtyOnHand()))
                .toList();
        List<ProvinceStock> provinces = repository.stockByProvince(matCd).stream()
                .map(p -> new ProvinceStock(p.province(), p.qtyOnHand()))
                .toList();
        List<StockBalance> balances = repository.stockBalances(matCd).stream()
                .map(b -> new StockBalance(b.region(), b.province(), b.costCentre(), b.gradeCd(), showPrice ? b.unitPrice() : null, b.qtyOnHand(), b.reorderQty(), b.uomCd()))
                .toList();

        String uom = m.uom() != null ? m.uom() : balances.stream().map(StockBalance::uom).filter(u -> u != null).findFirst().orElse(null);
        Material material = new Material(m.matCd(), m.matNm(), uom, showPrice ? m.unitPrice() : null);
        return new MaterialDetailsReport(material, showPrice, regions, provinces, balances, clock.instant());
    }

    public static String normaliseMatCd(String raw) {
        String matCd = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (!MAT_CD.matcher(matCd).matches()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Enter a valid material code.");
        }
        return matCd;
    }

    /** DISCO1 -> DD1, as the MIS screen shows it. Other values are returned unchanged. */
    static String regionCode(String region) {
        if (region != null && region.matches("^DISCO\\d$")) {
            return "DD" + region.charAt(5);
        }
        return region;
    }

    /** Escape LIKE wildcards so user input is matched literally. */
    static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
