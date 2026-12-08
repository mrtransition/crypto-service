package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;

@Data
public class GenerateKeyRequest {

    /**
     * AES / SM4 / CHACHA20 / HMAC / RSA / EC / ED25519 / SM2
     */
    @NotBlank
    private String type;

    /**
     * 密钥长度（位）。AES:128/256，RSA:2048/3072/4096，HMAC 任意 128~1024。
     */
    private Integer size;

    /**
     * 可选的自定义 keyId；不传则自动生成。
     */
    private String id;
}
