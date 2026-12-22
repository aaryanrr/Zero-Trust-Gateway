package com.waf.zerotrustgateway.core.upload;

import static org.assertj.core.api.Assertions.assertThat;

import com.waf.zerotrustgateway.core.engine.InspectionOptions;
import com.waf.zerotrustgateway.core.engine.InspectionResult;
import com.waf.zerotrustgateway.core.engine.ProtocolPolicy;
import com.waf.zerotrustgateway.core.engine.ProtocolValidator;
import com.waf.zerotrustgateway.core.engine.RuleEngine;
import com.waf.zerotrustgateway.core.engine.WafInspector;
import com.waf.zerotrustgateway.core.http.HttpRequestData;
import com.waf.zerotrustgateway.core.parse.ParseLimits;
import com.waf.zerotrustgateway.core.parse.RequestParser;
import com.waf.zerotrustgateway.core.rules.RuleLoader;
import org.junit.jupiter.api.Test;

class FileTypeCheckerTest {

    private static final String PNG = "\u0089PNG\r\n\u001a\n\u0000\u0000\u0000\rIHDR";
    private static final String JPEG = "\u00ff\u00d8\u00ff\u00e0\u0000\u0010JFIF";

    @Test
    void acceptsFilesThatAreWhatTheyClaim() {
        assertThat(FileTypeChecker.mismatch("photo.PNG", PNG)).isNull();
        assertThat(FileTypeChecker.mismatch("me.jpeg", JPEG)).isNull();
        assertThat(FileTypeChecker.mismatch("doc.pdf", "%PDF-1.7\n")).isNull();
        assertThat(FileTypeChecker.mismatch("sheet.xlsx", "PK\u0003\u0004\u0014\u0000")).isNull();
        assertThat(FileTypeChecker.mismatch("notes.txt", "hello")).isNull();
        assertThat(FileTypeChecker.mismatch("noextension", "anything")).isNull();
        assertThat(FileTypeChecker.mismatch("empty.png", "")).isNull();
    }

    @Test
    void flagsDisguisedFiles() {
        assertThat(FileTypeChecker.mismatch("photo.jpg", "<?php system($_GET['c']); ?>")).contains("not a JPEG");
        assertThat(FileTypeChecker.mismatch("avatar.png", JPEG)).contains("not a PNG");
        assertThat(FileTypeChecker.mismatch("C:\\fakepath\\invoice.pdf", "<html>")).contains("not a PDF");
    }

    @Test
    void flagsExecutablesWhateverTheirName() {
        assertThat(FileTypeChecker.mismatch("readme.txt", "MZ\u0090\u0000\u0003")).contains("Windows executable");
        assertThat(FileTypeChecker.mismatch("data.bin", "\u007fELF\u0002\u0001")).contains("ELF");
        assertThat(FileTypeChecker.mismatch("run.png", "#!/bin/sh\nrm -rf /")).contains("interpreter");
    }

    @Test
    void inspectorReportsMismatchedUploads() {
        WafInspector inspector = new WafInspector(new ProtocolValidator(ProtocolPolicy.DEFAULTS),
                new RequestParser(ParseLimits.DEFAULTS), new RuleEngine(RuleLoader.loadBuiltIn()));
        String body = "--b\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n"
                + "Content-Type: image/png\r\n\r\nGIF89a....\r\n--b--\r\n";
        HttpRequestData request = HttpRequestData.builder("POST", "/upload")
                .header("Host", "example.com").header("User-Agent", "Mozilla/5.0")
                .body("multipart/form-data; boundary=b", body).build();
        InspectionResult result = inspector.inspect(request, InspectionOptions.defaults());
        assertThat(result.matches()).anySatisfy(m -> {
            assertThat(m.ruleId()).isEqualTo(200190);
            assertThat(m.target()).isEqualTo("FILES:avatar");
        });
    }
}
