package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class SymmetricEncryptRequest {

    /**
     * AES-GCM-128 / AES-GCM-256 / SM4-GCM / CHACHA20-POLY1305
     */
    @NotBlank
    private String algorithm;

    private String keyId;

    /**
     * 内联密钥，Base64。仅在 allow-inline-keys=true 时可用。
     */
    private String key;

    /**
     * 12 字节 IV/Nonce，Base64。不传则服务端通过 CSPRNG 生成。
     */
    private String iv;

    /**
     * 附加认证数据，UTF-8 文本，可选。
     */
    private String aad;

    /**
     * 明文，UTF-8 文本。
     */
    @NotNull
    private String plaintext;
}
