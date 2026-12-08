package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class KdfRequest {

    /**
     * PBKDF2-SHA256
     */
    @NotBlank
    private String algorithm;

    @NotNull
    private String password;

    /**
     * 盐，Base64。不传则生成 16 字节随机盐（推荐每个用途独立盐）。
     */
    private String salt;

    /**
     * 迭代次数，默认 310000。
     */
    private Integer iterations;

    /**
     * 派生密钥长度（位），默认 256。
     */
    private Integer keyLengthBits;
}
