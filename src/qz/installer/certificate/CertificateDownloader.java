package qz.installer.certificate;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import qz.common.Constants;

import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

public class CertificateDownloader {
    private static final Logger log = LogManager.getLogger(CertificateDownloader.class);
    private final String baseUrl;

    public CertificateDownloader(String baseUrl) {
        if (baseUrl == null || baseUrl.trim().isEmpty()) {
            throw new IllegalArgumentException("POS endpoint URL cannot be empty");
        }
        this.baseUrl = baseUrl.trim();
    }

    public X509Certificate downloadCertificate() throws Exception {
        URL url = new URL(baseUrl + Constants.ROOT_CERT_PATH);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setConnectTimeout(30000);
        conn.setReadTimeout(30000);
        
        try {
            if (conn.getResponseCode() != 200) {
                throw new IOException("Failed to download certificate: " + conn.getResponseMessage());
            }

            try (InputStream in = conn.getInputStream()) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                X509Certificate cert = (X509Certificate) cf.generateCertificate(in);
                
                // Validate certificate
                validateCertificate(cert);
                
                return cert;
            }
        } finally {
            conn.disconnect();
        }
    }
    
    private void validateCertificate(X509Certificate cert) throws CertificateException {
        // Verify certificate is valid
        cert.checkValidity();
        
        // Verify it's a CA certificate
        if (cert.getBasicConstraints() < 0) {
            throw new CertificateException("Downloaded certificate is not a CA certificate");
        }
        
        log.info("Downloaded valid CA certificate from {}", baseUrl);
    }
}
