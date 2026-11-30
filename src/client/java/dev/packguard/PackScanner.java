package dev.packguard;

import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.zip.*;

public final class PackScanner {
    public enum Level { SAFE, SUSPICIOUS, DANGEROUS, ERROR }

    public record Result(Level level, List<String> findings, String sha1) {
        public String summary() {
            StringBuilder sb = new StringBuilder();
            int n = 0;
            for (String f : findings) {
                if (n++ >= 10) { sb.append("... +").append(findings.size() - 10).append(" more\n"); break; }
                sb.append(f).append('\n');
            }
            if (findings.isEmpty()) sb.append("Only normal resource-pack file types found.\n");
            sb.append("SHA-1: ").append(sha1 == null ? "?" : sha1);
            return sb.toString();
        }
    }

    private static final long MAX_DOWNLOAD = 300L * 1024 * 1024;
    private static final long MAX_UNCOMPRESSED = 1500L * 1024 * 1024;
    private static final int MAX_ENTRIES = 50_000;
    private static final long MAX_RATIO = 200;

    private static final Set<String> OK_EXT = Set.of(
            "png", "ogg", "json", "mcmeta", "txt", "md", "properties", "lang",
            "fsh", "vsh", "glsl", "ttf", "otf", "bin");
    private static final Set<String> BAD_EXT = Set.of(
            "exe", "dll", "jar", "class", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
            "wsf", "wsh", "hta", "lnk", "scr", "msi", "com", "pif", "cpl", "sh", "py", "pyc",
            "so", "dylib", "reg", "url", "gadget", "inf", "jnlp", "appref-ms", "iso", "img");

    private static final HttpClient HTTP = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NORMAL)
            .connectTimeout(Duration.ofSeconds(15)).build();

    public static CompletableFuture<Result> scan(String url, String serverHash) {
        return CompletableFuture.supplyAsync(() -> {
            List<String> f = new ArrayList<>();
            Level level = Level.SAFE;
            Path tmp = null;
            try {
                URI uri = URI.create(url);
                String scheme = String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT);
                if (!scheme.equals("http") && !scheme.equals("https"))
                    return new Result(Level.DANGEROUS, List.of("[X] Non-http(s) URL: " + scheme), null);
                if (scheme.equals("http")) { f.add("[!] Plain http (file can be tampered with in transit)"); level = up(level, Level.SUSPICIOUS); }
                String host = uri.getHost() == null ? "" : uri.getHost();
                if (host.matches("\\d+\\.\\d+\\.\\d+\\.\\d+") || host.contains(":")) {
                    f.add("[!] Pack hosted on a raw IP address"); level = up(level, Level.SUSPICIOUS);
                }

                tmp = Files.createTempFile("packguard", ".zip");
                HttpResponse<InputStream> resp = HTTP.send(
                        HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(60)).GET().build(),
                        HttpResponse.BodyHandlers.ofInputStream());
                if (resp.statusCode() != 200)
                    return new Result(Level.ERROR, List.of("[!] HTTP " + resp.statusCode()), null);

                MessageDigest sha = MessageDigest.getInstance("SHA-1");
                long total = 0;
                try (InputStream in = resp.body(); OutputStream out = Files.newOutputStream(tmp)) {
                    byte[] buf = new byte[65536]; int r;
                    while ((r = in.read(buf)) > 0) {
                        total += r;
                        if (total > MAX_DOWNLOAD)
                            return new Result(Level.DANGEROUS, List.of("[X] Pack larger than 300 MB"), null);
                        sha.update(buf, 0, r); out.write(buf, 0, r);
                    }
                }
                String hex = HexFormat.of().formatHex(sha.digest());
                if (serverHash == null || serverHash.isBlank()) {
                    f.add("[!] Server sent no hash (PackGuard pins the scanned file's hash for you)");
                    level = up(level, Level.SUSPICIOUS);
                } else if (!serverHash.equalsIgnoreCase(hex)) {
                    f.add("[!] File hash differs from the one the server announced");
                    level = up(level, Level.SUSPICIOUS);
                }

                level = up(level, inspectZip(tmp, total, f));
                return new Result(level, f, hex);
            } catch (Throwable t) {
                return new Result(Level.ERROR, List.of("[!] Scan failed: " + t.getClass().getSimpleName()), null);
            } finally {
                if (tmp != null) try { Files.deleteIfExists(tmp); } catch (IOException ignored) {}
            }
        });
    }

    private static Level inspectZip(Path file, long compressed, List<String> f) throws IOException {
        Level level = Level.SAFE;
        long uncompressed = 0; int entries = 0; boolean shaders = false;
        int macJunk = 0; List<String> unusual = new ArrayList<>();
        byte[] buf = new byte[65536];
        try (ZipInputStream zin = new ZipInputStream(new BufferedInputStream(Files.newInputStream(file)))) {
            ZipEntry e;
            while ((e = zin.getNextEntry()) != null) {
                if (++entries > MAX_ENTRIES) { f.add("[X] Too many files (zip bomb?)"); return Level.DANGEROUS; }
                String name = e.getName();
                String lower = name.toLowerCase(Locale.ROOT);

                if (name.startsWith("/") || name.contains("\\") || name.contains(":")
                        || Arrays.asList(name.split("/")).contains("..")) {
                    f.add("[X] Path traversal / absolute path: " + shortName(name));
                    level = up(level, Level.DANGEROUS);
                }
                byte[] head = new byte[8]; int hl = 0, r;
                while ((r = zin.read(buf)) > 0) {
                    if (hl < 8) { int c = Math.min(8 - hl, r); System.arraycopy(buf, 0, head, hl, c); hl += c; }
                    uncompressed += r;
                    if (uncompressed > MAX_UNCOMPRESSED || uncompressed > Math.max(compressed, 1) * MAX_RATIO) {
                        f.add("[X] Extracts to a huge size (zip bomb)"); return Level.DANGEROUS;
                    }
                }
                if (e.isDirectory()) continue;

                String base = lower.substring(lower.lastIndexOf('/') + 1);
                String clean = base.replaceAll("[. ]+$", ""); // "evil.exe." / "evil.exe " tricks
                int dot = clean.lastIndexOf('.');
                String ext = dot < 0 ? "" : clean.substring(dot + 1);

                if (BAD_EXT.contains(ext)) {
                    f.add("[X] Executable/script file: " + shortName(name)); level = up(level, Level.DANGEROUS);
                } else if (isExecutableMagic(head, hl)) {
                    f.add("[X] Executable content disguised as ." + ext + ": " + shortName(name));
                    level = up(level, Level.DANGEROUS);
                } else if (isMacJunk(lower)) {
                    macJunk++; // harmless macOS zip metadata; executable checks above still apply
                } else if (hl >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4) {
                    f.add("[!] Nested archive: " + shortName(name)); level = up(level, Level.SUSPICIOUS);
                } else if (!OK_EXT.contains(ext) && !name.endsWith("/")) {
                    unusual.add(shortName(name)); level = up(level, Level.SUSPICIOUS);
                } else if (ext.equals("png") && !(hl >= 4 && (head[0] & 0xFF) == 0x89 && head[1] == 'P' && head[2] == 'N' && head[3] == 'G')) {
                    f.add("[!] .png that is not a PNG: " + shortName(name)); level = up(level, Level.SUSPICIOUS);
                } else if (ext.equals("ogg") && !(hl >= 4 && head[0] == 'O' && head[1] == 'g' && head[2] == 'g' && head[3] == 'S')) {
                    f.add("[!] .ogg that is not OGG: " + shortName(name)); level = up(level, Level.SUSPICIOUS);
                }
                if (lower.contains("/shaders/")) shaders = true;
            }
        } catch (ZipException ze) {
            f.add("[X] Corrupt/invalid ZIP"); return Level.DANGEROUS;
        }
        if (!unusual.isEmpty()) {
            f.add("[!] " + unusual.size() + " unusual file(s), e.g. "
                    + String.join(", ", unusual.subList(0, Math.min(3, unusual.size()))));
        }
        if (macJunk > 0) f.add("[i] " + macJunk + " macOS metadata files (__MACOSX, harmless)");
        if (shaders) f.add("[i] Contains custom shaders (can lag/crash GPU, cannot run programs)");
        return level;
    }

    private static boolean isExecutableMagic(byte[] h, int n) {
        if (n >= 2 && h[0] == 'M' && h[1] == 'Z') return true;                           // Windows PE
        if (n >= 4 && h[0] == 0x7F && h[1] == 'E' && h[2] == 'L' && h[3] == 'F') return true; // ELF
        if (n >= 4 && (h[0] & 0xFF) == 0xCA && (h[1] & 0xFF) == 0xFE && (h[2] & 0xFF) == 0xBA && (h[3] & 0xFF) == 0xBE) return true; // Java class
        if (n >= 2 && h[0] == '#' && h[1] == '!') return true;                           // script
        return n >= 4 && h[0] == 'L' && h[1] == 0 && h[2] == 0 && h[3] == 0;             // .lnk
    }

    private static boolean isMacJunk(String lower) {
        String base = lower.substring(lower.lastIndexOf('/') + 1);
        return lower.startsWith("__macosx/") || base.equals(".ds_store") || base.startsWith("._");
    }

    private static String shortName(String s) { return s.length() > 60 ? "..." + s.substring(s.length() - 57) : s; }
    private static Level up(Level a, Level b) { return b.ordinal() > a.ordinal() ? b : a; }
}
