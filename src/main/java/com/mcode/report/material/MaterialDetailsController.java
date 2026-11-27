package com.mcode.report.material;


import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.mcode.audit.AuditEvent;
import com.mcode.audit.AuditLog;
import com.mcode.auth.SessionService;
import com.mcode.security.ClientIpResolver;
import com.mcode.security.CurrentSession;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Material details report. Login required (SecurityConfig), rate limited per user (ReportRateLimiter),
 * every report view written to the audit log.
 */
@RestController
@RequestMapping(path = "/api/reports", produces = MediaType.APPLICATION_JSON_VALUE)
public class MaterialDetailsController {

    private final MaterialDetailsService service;
    private final AuditLog audit;
    private final ClientIpResolver ipResolver;

    public MaterialDetailsController(MaterialDetailsService service, AuditLog audit, ClientIpResolver ipResolver) {
        this.service = service;
        this.audit = audit;
        this.ipResolver = ipResolver;
    }

    /**
     * GET /api/reports/materials?q=&page=0&size=25 - one page of materials sorted by code.
     * Without q, all active materials; with q, those whose code starts with, or name contains, it.
     */
    @GetMapping("/materials")
    public ResponseEntity<MaterialDetailsService.MaterialPage> list(@RequestParam(name = "q", required = false) String q,
                                                                    @RequestParam(name = "page", defaultValue = "0") int page,
                                                                    @RequestParam(name = "size", defaultValue = "25") int size) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(service.list(q, page, size));
    }

    /** GET /api/reports/material-details/{matCd} - the full report for one material. */
    @GetMapping("/material-details/{matCd}")
    public ResponseEntity<MaterialDetailsService.MaterialDetailsReport> details(@PathVariable("matCd") String matCd,
                                                                                HttpServletRequest request) {
        MaterialDetailsService.MaterialDetailsReport report = service.getReport(matCd);
        SessionService.AuthenticatedSession s = CurrentSession.get();
        audit.record(AuditEvent.REPORT_VIEW, AuditEvent.SUCCESS, s.user().userId(), s.user().mobileNo(),
                ipResolver.resolve(request), "material-details " + report.material().matCd());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(report);
    }
}
