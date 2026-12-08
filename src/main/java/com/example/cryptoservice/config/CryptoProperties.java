package com.example.cryptoservice.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * 服务配置项。
 *
 * <pre>
 * crypto:
 *   demo-keys: true
 *   policy:
 *     allowed-algorithms: [AES-GCM-256, SM4-GCM, SHA-256]
 *     allow-inline-keys: false
 *   keys:
 *     - id: biz-aes
 *       type: AES
 *       secret: &lt;base64&gt;
 *     - id: biz-rsa
 *       type: RSA
 *       private-key: &lt;PKCS#8 base64&gt;
 *       public-key: &lt;X.509 base64&gt;
 * </pre>
 */
@Data
@ConfigurationProperties(prefix = "crypto")
public class CryptoProperties {

    /**
     * 是否生成一组便于快速体验的演示密钥。生产环境应关闭。
     */
    private boolean demoKeys = true;

    private Policy policy = new Policy();

    private List<KeyConfig> keys = new ArrayList<>();

    @Data
    public static class Policy {

        /**
         * 算法白名单，为空表示允许服务支持的全部推荐算法。
         * 弱算法（DES、3DES、RC4、AES-ECB、MD5、SHA-1 等）无论白名单如何配置都会被拒绝。
         */
        private List<String> allowedAlgorithms = new ArrayList<>();

        /**
         * 是否允许请求直接携带密钥材料。生产环境建议关闭，仅通过 keyId 引用服务端托管的密钥。
         */
        private boolean allowInlineKeys = true;
    }

    @Data
    public static class KeyConfig {

        private String id;

        /**
         * AES / SM4 / CHACHA20 / HMAC / RSA / EC / ED25519 / SM2
         */
        private String type;

        /**
         * 对称密钥或 HMAC 密钥，Base64。
         */
        private String secret;

        /**
         * PKCS#8 私钥，Base64 或 PEM。
         */
        private String privateKey;

        /**
         * X.509 公钥，Base64 或 PEM。
         */
        private String publicKey;
    }
}
