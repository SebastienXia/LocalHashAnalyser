package features;
import  java.security.MessageDigest;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;

public class HashFile {
    // Method get the SHA256 of a file
    public static BodyHashFile getHash(Path pathFile) {
        if (!Files.exists(pathFile)) {
            return null;
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            MessageDigest md_hash_md5 = MessageDigest.getInstance("MD5");
            try (InputStream is = Files.newInputStream(pathFile)) {
                byte[] buffer = new byte[8192];
                int bytesRead;
                while ((bytesRead = is.read(buffer)) != -1) {
                    md.update(buffer, 0, bytesRead);
                    md_hash_md5.update(buffer, 0, bytesRead);
                }
            }
            byte[] encodedhash256 = md.digest();
            byte[] encodedhashMD5 = md_hash_md5.digest();
            
            BodyHashFile hashBody = new BodyHashFile(bytesToHex(encodedhash256), bytesToHex(encodedhashMD5));
            return hashBody;

        } catch (NoSuchAlgorithmException | IOException e){
            throw new RuntimeException(e);
        }
    }
    private static String bytesToHex(byte[] hash) {
        StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append(0);
                }
                hexString.append(hex);
            }
            return hexString.toString();
    }

    // Main section
    public static void main(String[] args) {
        Path input = Path.of("/home/sebastien/Bureau/LocalHashAnalyser/LocalHashAnalyserCode/samples/module5.pdf_fr-FR_136de46b-4050-433f-976f-9dd6ff282078.pdf");
        BodyHashFile hash = getHash(input);
        if (hash != null) {
            System.out.println("Input: " + input);
            System.out.println("SHA-256 Hash: " + hash.getSha256());
            System.out.println("MD5 Hash: " + hash.getMd5());
        }
    }
}