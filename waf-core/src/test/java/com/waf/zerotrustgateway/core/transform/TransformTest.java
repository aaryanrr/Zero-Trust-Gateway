package com.waf.zerotrustgateway.core.transform;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class TransformTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "/a/b/../c|/a/c",
            "/a/./b//c|/a/b/c",
            "..\\..\\windows\\win.ini|windows/win.ini",
            "/../../etc/passwd|/etc/passwd",
            "a/b/|a/b/",
            "/|/"
    })
    void normalizePath(String input, String expected) {
        assertThat(Transform.NORMALIZE_PATH.apply(input)).isEqualTo(expected);
    }

    @Test
    void cmdLineDeobfuscatesShell() {
        assertThat(Transform.CMD_LINE.apply("c^a\"t /e't'c/pa\\sswd")).isEqualTo("cat/etc/passwd");
        assertThat(Transform.CMD_LINE.apply("PING,-c;1   127.0.0.1")).isEqualTo("ping -c 1 127.0.0.1");
        assertThat(Transform.CMD_LINE.apply("system (id)")).isEqualTo("system(id)");
    }

    @Test
    void shellUnquoteKeepsSeparators() {
        assertThat(Transform.SHELL_UNQUOTE.apply(";C'a't /e\"tc/pass\\wd | i^d")).isEqualTo(";cat /etc/passwd | id");
    }

    @Test
    void comments() {
        assertThat(Transform.REPLACE_COMMENTS.apply("UNION/**/SELECT/*x*/1")).isEqualTo("UNION SELECT 1");
        assertThat(Transform.REPLACE_COMMENTS.apply("UNION/*unterminated")).isEqualTo("UNION ");
        assertThat(Transform.REMOVE_COMMENTS.apply("<scr<!-- x -->ipt>")).isEqualTo("<script>");
        assertThat(Transform.REMOVE_COMMENTS.apply("SEL/**/ECT")).isEqualTo("SELECT");
    }

    @Test
    void whitespace() {
        assertThat(Transform.COMPRESS_WHITESPACE.apply("a\t\n\u000b\u00a0 b")).isEqualTo("a b");
        assertThat(Transform.REMOVE_WHITESPACE.apply("a \tb\u3000c")).isEqualTo("abc");
    }

    @Test
    void unicodeNormalizationFoldsFullWidth() {
        assertThat(Transform.UNICODE_NORMALIZE.apply("\uFF1Cscript\uFF1E")).isEqualTo("<script>");
    }

    @Test
    void nulls() {
        assertThat(Transform.REMOVE_NULLS.apply("a\0b\0")).isEqualTo("ab");
    }

    @Test
    void lookupByRuleName() {
        assertThat(Transform.fromRuleName("urldecodeuni")).isEqualTo(Transform.URL_DECODE_UNI);
        assertThat(Transform.fromRuleName("cmdLine")).isEqualTo(Transform.CMD_LINE);
        assertThatIllegalArgumentException().isThrownBy(() -> Transform.fromRuleName("base64"));
    }
}
