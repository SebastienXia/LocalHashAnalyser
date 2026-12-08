package features;
public class BodyHashFile {
    private String sha256;
    private String md5;
    
    public BodyHashFile(String sha256, String md5) {
        this.sha256 = sha256;
        this.md5 = md5;
    }

    public String getMd5() {
        return md5;
    }
    public String getSha256() {
        return sha256;
    }
    public void setMd5(String md5) {
        this.md5 = md5;
    }
    public void setSha256(String sha256) {
        this.sha256 = sha256;
    }
}
