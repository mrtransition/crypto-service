package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;

@Data
public class PasswordHashRequest {

    /**
     * ARGON2ID / BCRYPT / SCRYPT / PBKDF2-SHA256
     */
    @NotBlank
    private String algorithm;

    @NotNull
    private String password;

    /**
     * 盐，Base64，可选；不传则生成 16 字节随机盐。
     */
    private String salt;

    /**
     * Argon2 内存开销（KB），默认 65536。
     */
    private Integer memoryKb;

    /**
     * Argon2 迭代次数，默认 3。
     */
    private Integer iterations;

    /**
     * Argon2 并行度，默认 1。
     */
    private Integer parallelism;

    /**
     * BCrypt cost，默认 12。
     */
    private Integer cost;

    /**
     * scrypt N，默认 16384。
     */
    private Integer n;

    /**
     * scrypt r，默认 8。
     */
    private Integer r;

    /**
     * scrypt p，默认 1。
     */
    private Integer p;

    /**
     * 输出长度（位），默认 256。
     */
    private Integer keyLengthBits;
}
