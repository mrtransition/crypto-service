package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class EnvelopeCreateRequest {

    /**
     * 业务数据，Base64。
     */
    @NotBlank
    private String payload;

    /**
     * 数据加密算法，默认 AES-GCM-256。
     */
    private String symmetricAlgorithm = "AES-GCM-256";

    /**
     * 数据密钥封装算法，默认 RSA-OAEP-SHA256。
     */
    private String keyEncryptionAlgorithm = "RSA-OAEP-SHA256";

    private String publicKeyId;

    private String publicKey;

    /**
     * 附加认证数据，UTF-8 文本，可选。
     */
    private String aad;
}
