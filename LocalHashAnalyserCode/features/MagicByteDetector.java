package features;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

public class MagicByteDetector {

    // Dictionary mapping each file extension to its expected hexadecimal signature
    private static final Map<String, String> SIGNATURES = Map.of(
        "pdf", "25504446", // %PDF
        "exe", "4d5a",     // MZ (Windows Executable)
        "zip", "504b0304", // PK.. (ZIP / DOCX / JAR archive)
        "png", "89504e47", // .PNG
        "jpg", "ffd8ff"    // JPEG
    );

    /**
     * Checks if the file's binary header matches its extension.
     *
     * @param pathFile Path to the file to analyze
     * @return true if the file is consistent (or extension is unknown), false if spoofed
     */
    public static boolean isValidFileType(Path pathFile) {
        if (!Files.exists(pathFile) || !Files.isRegularFile(pathFile)) {
            return false;
        }

        String extension = getFileExtension(pathFile);

        // If the extension is not in our known signatures database, allow it
        if (!SIGNATURES.containsKey(extension)) {
            return true;
        }

        String expectedHex = SIGNATURES.get(extension);
        String actualHex = readHeaderHex(pathFile, 8);

        return actualHex.startsWith(expectedHex);
    }

    // 1. Cleanly extract the file extension
    private static String getFileExtension(Path path) {
        String fileName = path.getFileName().toString().toLowerCase(Locale.ROOT);
        int dotIndex = fileName.lastIndexOf('.');
        return (dotIndex != -1 && dotIndex < fileName.length() - 1)
                ? fileName.substring(dotIndex + 1)
                : "";
    }

    // 2. Read the first N bytes and convert them to hexadecimal
    private static String readHeaderHex(Path path, int numBytes) {
        try (InputStream is = Files.newInputStream(path)) {
            byte[] buffer = new byte[numBytes];
            int bytesRead = is.read(buffer);
            if (bytesRead <= 0) {
                return "";
            }
            return bytesToHex(buffer, bytesRead);
        } catch (IOException e) {
            return "";
        }
    }

    // 3. Convert only the exact number of read bytes (bytesRead) to hex
    private static String bytesToHex(byte[] bytes, int length) {
        StringBuilder hexString = new StringBuilder();
        for (int i = 0; i < length; i++) {
            String hex = Integer.toHexString(0xff & bytes[i]);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }

    // Quick test
    public static void main(String[] args) {
        Path pdfTest = Path.of("/home/sebastien/Bureau/LocalHashAnalyser/LocalHashAnalyserCode/samples/module5.pdf_fr-FR_136de46b-4050-433f-976f-9dd6ff282078.pdf.exe");
        System.out.println("Is file valid? " + isValidFileType(pdfTest));
    }
}