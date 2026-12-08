import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;

import features.*;

public class DirectoryScanner {

    /**
     * Overloaded method for backward compatibility (scans without live callback).
     */
    public static List<AnalysisReport> scanDirectory(Path targetDir) throws IOException {
        return scanDirectory(targetDir, null);
    }

    /**
     * Recursively scans a directory, builds an AnalysisReport for each regular file,
     * and notifies the optional callback in real time.
     */
    public static List<AnalysisReport> scanDirectory(Path targetDir, Consumer<AnalysisReport> onReportFound) throws IOException {
        List<AnalysisReport> reports = new ArrayList<>();

        try (Stream<Path> paths = Files.walk(targetDir)) {
            paths.filter(Files::isRegularFile).forEach(file -> {
                try {
                    long size = Files.size(file);
                    BodyHashFile hashes = HashFile.getHash(file);
                    boolean validType = MagicByteDetector.isValidFileType(file);

                    if (hashes != null) {
                        AnalysisReport report = new AnalysisReport(
                            file,
                            size,
                            hashes.getSha256(),
                            hashes.getMd5(),
                            validType
                        );
                        reports.add(report);

                        // Send report immediately to the GUI if a listener is attached
                        if (onReportFound != null) {
                            onReportFound.accept(report);
                        }
                    }
                } catch (Exception e) {
                    System.err.println("[!] Skipped file (access denied or locked): " + file);
                }
            });
        }
        return reports;
    }

    /**
     * Groups reports by their SHA-256 hash and returns only groups with duplicates (clones).
     */
    public static Map<String, List<AnalysisReport>> findClones(List<AnalysisReport> reports) {
        Map<String, List<AnalysisReport>> groupedByHash = new HashMap<>();

        for (AnalysisReport report : reports) {
            groupedByHash
                .computeIfAbsent(report.sha256(), k -> new ArrayList<>())
                .add(report);
        }

        Map<String, List<AnalysisReport>> clones = new HashMap<>();
        for (Map.Entry<String, List<AnalysisReport>> entry : groupedByHash.entrySet()) {
            if (entry.getValue().size() > 1) {
                clones.put(entry.getKey(), entry.getValue());
            }
        }
        return clones;
    }
}