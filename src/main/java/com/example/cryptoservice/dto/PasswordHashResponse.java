package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class PasswordHashResponse {

    private String algorithm;
    /**
     * 自包含盐与参数的编码串，可直接持久化。
     */
    private String encoded;
}
