package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class SignResponse {

    private String algorithm;
    private String keyId;
    /**
     * 签名值，Base64。ECDSA/SM2 为 ASN.1 DER 编码。
     */
    private String signature;
}
