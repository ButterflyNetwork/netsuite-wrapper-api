
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

public class NetSuiteJwtGenerator {

    public static String generateJwtToken(String certId, String clientId, String accountId,
                                 String keystorePath, String keystorePassword, String certAlias) throws Exception {
        
        // Match Postman URL Logic: replace underscores with hyphens for the URL
        String urlAccountId = accountId.replace("_", "-").toLowerCase();
        String tokenUrl = "https://" + urlAccountId + ".suitetalk.api.netsuite.com/services/rest/auth/oauth2/v1/token";
        
        ObjectMapper objectMapper = new ObjectMapper();
        
        // 1. Header (PS256)
        ObjectNode header = objectMapper.createObjectNode();
        header.put("typ", "JWT");
        header.put("alg", "PS256");
        header.put("kid", certId.trim());
        
        // 2. Payload (Matching Postman exactly)
        long currentTime = Instant.now().getEpochSecond();
        ObjectNode payload = objectMapper.createObjectNode();
        payload.put("iss", clientId.trim());
        payload.put("scope", "rest_webservices"); // THE MISSING LINK
        payload.put("aud", tokenUrl);
        payload.put("exp", currentTime + 3600);
        payload.put("iat", currentTime);
        
        // 3. Encode Parts
        String encodedHeader = Base64.getUrlEncoder().withoutPadding().encodeToString(objectMapper.writeValueAsBytes(header));
        String encodedPayload = Base64.getUrlEncoder().withoutPadding().encodeToString(objectMapper.writeValueAsBytes(payload));
        String signingInput = encodedHeader + "." + encodedPayload;
        
        // 4. Sign with PSS (PS256)
        KeyStore ks = KeyStore.getInstance("JKS");
        try (InputStream is = Thread.currentThread().getContextClassLoader().getResourceAsStream(keystorePath)) {
            ks.load(is, keystorePassword.toCharArray());
        }
        PrivateKey privKey = (PrivateKey) ks.getKey(certAlias, keystorePassword.toCharArray());
        
        Signature sig = Signature.getInstance("RSASSA-PSS");
        sig.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        sig.initSign(privKey);
        sig.update(signingInput.getBytes(StandardCharsets.UTF_8));
        
        return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
    }
}