import java.nio.file.Path;

/**
 * Immutable data model representing the analysis results of a single file.
 */
public record AnalysisReport(
    Path filePath,
    long fileSizeBytes,
    String sha256,
    String md5,
    boolean isValidType
) {}