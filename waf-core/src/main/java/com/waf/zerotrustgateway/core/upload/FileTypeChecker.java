package com.waf.zerotrustgateway.core.upload;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Compares an uploaded file's first bytes with what its name claims. Catches the classic
 * "shell.php renamed to photo.jpg" and executables smuggled inside harmless-looking uploads.
 */
public final class FileTypeChecker {

    /** Signatures of formats that are code no matter what the file is called. */
    private static final List<Signature> EXECUTABLE = List.of(
            new Signature("Windows executable", 0, bytes(0x4D, 0x5A, 0x90, 0x00)),
            new Signature("Windows executable", 0, bytes(0x4D, 0x5A, 0x50, 0x00)),
            new Signature("ELF executable", 0, bytes(0x7F, 'E', 'L', 'F')),
            new Signature("Mach-O executable", 0, bytes(0xCF, 0xFA, 0xED, 0xFE)),
            new Signature("Mach-O executable", 0, bytes(0xFE, 0xED, 0xFA, 0xCF)),
            new Signature("Java class file", 0, bytes(0xCA, 0xFE, 0xBA, 0xBE)),
            new Signature("script with interpreter line", 0, ascii("#!/")));

    /** What the first bytes must look like for each extension we know. */
    private static final Map<String, List<Signature>> BY_EXTENSION = Map.ofEntries(
            Map.entry("jpg", List.of(new Signature("JPEG", 0, bytes(0xFF, 0xD8, 0xFF)))),
            Map.entry("jpeg", List.of(new Signature("JPEG", 0, bytes(0xFF, 0xD8, 0xFF)))),
            Map.entry("png", List.of(new Signature("PNG", 0, bytes(0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A)))),
            Map.entry("gif", List.of(new Signature("GIF", 0, ascii("GIF87a")), new Signature("GIF", 0, ascii("GIF89a")))),
            Map.entry("webp", List.of(new Signature("WebP", 8, ascii("WEBP")))),
            Map.entry("bmp", List.of(new Signature("BMP", 0, ascii("BM")))),
            Map.entry("ico", List.of(new Signature("ICO", 0, bytes(0, 0, 1, 0)))),
            Map.entry("tif", List.of(new Signature("TIFF", 0, ascii("II*\0")), new Signature("TIFF", 0, ascii("MM\0*")))),
            Map.entry("tiff", List.of(new Signature("TIFF", 0, ascii("II*\0")), new Signature("TIFF", 0, ascii("MM\0*")))),
            Map.entry("pdf", List.of(new Signature("PDF", 0, ascii("%PDF-")))),
            Map.entry("zip", zip()),
            Map.entry("docx", zip()),
            Map.entry("xlsx", zip()),
            Map.entry("pptx", zip()),
            Map.entry("odt", zip()),
            Map.entry("ods", zip()),
            Map.entry("odp", zip()),
            Map.entry("epub", zip()),
            Map.entry("gz", List.of(new Signature("gzip", 0, bytes(0x1F, 0x8B)))),
            Map.entry("7z", List.of(new Signature("7-Zip", 0, bytes('7', 'z', 0xBC, 0xAF, 0x27, 0x1C)))),
            Map.entry("rar", List.of(new Signature("RAR", 0, ascii("Rar!")))),
            Map.entry("mp4", List.of(new Signature("MP4", 4, ascii("ftyp")))),
            Map.entry("mov", List.of(new Signature("QuickTime", 4, ascii("ftyp")), new Signature("QuickTime", 4, ascii("moov")))),
            Map.entry("mp3", List.of(new Signature("MP3", 0, ascii("ID3")), new Signature("MP3", 0, bytes(0xFF, 0xFB)),
                    new Signature("MP3", 0, bytes(0xFF, 0xF3)), new Signature("MP3", 0, bytes(0xFF, 0xF2)))),
            Map.entry("wav", List.of(new Signature("WAV", 8, ascii("WAVE")))),
            Map.entry("ogg", List.of(new Signature("Ogg", 0, ascii("OggS")))),
            Map.entry("doc", List.of(new Signature("OLE document", 0, bytes(0xD0, 0xCF, 0x11, 0xE0)))),
            Map.entry("xls", List.of(new Signature("OLE document", 0, bytes(0xD0, 0xCF, 0x11, 0xE0)))),
            Map.entry("ppt", List.of(new Signature("OLE document", 0, bytes(0xD0, 0xCF, 0x11, 0xE0)))));

    private FileTypeChecker() {
    }

    /**
     * @param filename the name the client gave
     * @param head the first bytes of the content (ISO-8859-1 string, one char per byte)
     * @return why the content does not fit, or null if it does (or the type is unknown)
     */
    public static @Nullable String mismatch(String filename, String head) {
        if (head.isEmpty()) {
            return null;
        }
        for (Signature s : EXECUTABLE) {
            if (s.matches(head)) {
                return s.label() + " content in upload '" + shorten(filename) + "'";
            }
        }
        String extension = extension(filename);
        List<Signature> expected = extension == null ? null : BY_EXTENSION.get(extension);
        if (expected == null) {
            return null;
        }
        for (Signature s : expected) {
            if (s.matches(head)) {
                return null;
            }
        }
        return "'" + shorten(filename) + "' is not a " + expected.get(0).label() + " file";
    }

    static @Nullable String extension(String filename) {
        String name = filename.strip();
        int slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'));
        name = name.substring(slash + 1);
        int dot = name.lastIndexOf('.');
        return dot < 0 || dot == name.length() - 1 ? null : name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static String shorten(String filename) {
        return filename.length() <= 80 ? filename : filename.substring(0, 80) + "…";
    }

    private static List<Signature> zip() {
        return List.of(new Signature("ZIP-based", 0, ascii("PK\u0003\u0004")), new Signature("ZIP-based", 0, ascii("PK\u0005\u0006")));
    }

    private static String bytes(int... values) {
        StringBuilder sb = new StringBuilder();
        for (int v : values) {
            sb.append((char) (v & 0xFF));
        }
        return sb.toString();
    }

    private static String ascii(String s) {
        return s;
    }

    private record Signature(String label, int offset, String magic) {
        boolean matches(String head) {
            return head.startsWith(magic, offset);
        }
    }
}
