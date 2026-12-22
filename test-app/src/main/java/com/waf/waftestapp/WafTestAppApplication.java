package com.waf.waftestapp;

import org.jspecify.annotations.NonNull;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * A deliberately vulnerable backend that the WAF protects during development and tests.
 *
 * <p>Every endpoint reflects user input without validation so that attacks which get past the
 * gateway are visible in the response. <strong>Never expose this application directly.</strong>
 *
 * <p>Reflected text is always sent as {@code text/plain}, so a browser shows it instead of running
 * it: the echo still proves a payload got through, without making this app an XSS gadget.
 */
@SpringBootApplication
@RestController
@RequestMapping("/api/v1")
public class WafTestAppApplication {

    public static void main(String[] args) {
        SpringApplication.run(WafTestAppApplication.class, args);
    }

    /** Reflected input: target for SQL injection and reflected XSS payloads. */
    @GetMapping(value = "/supplements", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> searchSupplements(
            @RequestParam(name = "search", defaultValue = "all") @NonNull String search) {
        return ResponseEntity.ok()
                .contentType(MediaType.TEXT_PLAIN)
                .header("X-Content-Type-Options", "nosniff")
                .body("Searching inventory for: " + search + ". Results found: [Whey Protein, Creatine]");
    }

    /** Echoed JSON body: target for stored XSS and body-based injection payloads. */
    @PostMapping("/supplements/reviews")
    public ResponseEntity<ReviewResponse> submitReview(@RequestBody @NonNull ReviewPayload payload) {
        String reviewText = payload.review() != null ? payload.review() : "";
        return ResponseEntity.ok(new ReviewResponse("Review saved successfully!", reviewText));
    }

    /** Hardcoded credentials: target for brute force and credential stuffing. */
    @PostMapping(value = "/auth/login", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> login(@RequestBody @NonNull LoginCredentials credentials) {
        if ("admin".equals(credentials.username()) && "password123".equals(credentials.password())) {
            return ResponseEntity.ok("Login successful. Token: eyJhbGciOiJIUzI1Ni...");
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid credentials");
    }

    /** Path built from user input: target for path traversal / LFI payloads. */
    @GetMapping(value = "/files/receipts/{filename}", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> getReceiptFile(@PathVariable @NonNull String filename) {
        return ResponseEntity.ok()
                .contentType(MediaType.TEXT_PLAIN)
                .header("X-Content-Type-Options", "nosniff")
                .body("Serving file from: /var/lib/app/receipts/" + filename);
    }

    public record ReviewPayload(String review) {
    }

    public record ReviewResponse(String status, String echoText) {
    }

    public record LoginCredentials(String username, String password) {
    }
}
