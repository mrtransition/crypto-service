package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class EnvelopeOpenResponse {

    /**
     * 业务数据明文，Base64。
     */
    private String payload;
    private String symmetricAlgorithm;
    private String keyEncryptionAlgorithm;
}
