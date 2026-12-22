package com.waf.zerotrustgateway.core.transform;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class CommentAndInvisibleTest {

    @Test
    void onlyClosedHtmlCommentsAreRemoved() {
        // "<!-->" is a complete empty comment; the markup after it must survive.
        assertThat(Transform.REMOVE_COMMENTS.apply("x<!--><svg/onload=alert(1)>"))
                .isEqualTo("x<svg/onload=alert(1)>");
        assertThat(Transform.REMOVE_COMMENTS.apply("<scr<!-- a -->ipt>")).isEqualTo("<script>");
        // Unclosed: left alone rather than erasing everything after it.
        assertThat(Transform.REMOVE_COMMENTS.apply("<!-- <script>alert(1)</script>"))
                .isEqualTo("<!-- <script>alert(1)</script>");
    }

    @Test
    void mysqlExecutableCommentsKeepTheirContent() {
        assertThat(Transform.REPLACE_COMMENTS.apply("1 /*!50000UNION*/ /*!SELECT*/ 2").replaceAll("\\s+", " "))
                .isEqualTo("1 UNION SELECT 2");
        assertThat(Transform.REPLACE_COMMENTS.apply("UNION/**/SELECT")).isEqualTo("UNION SELECT");
    }

    @Test
    void invisibleCharactersAreRemoved() {
        assertThat(Transform.UNICODE_NORMALIZE.apply("java\uFEFFscr\u200Bipt:al\u00ADert(1)"))
                .isEqualTo("javascript:alert(1)");
        assertThat(Transform.UNICODE_NORMALIZE.apply("plain ascii")).isEqualTo("plain ascii");
    }
}
