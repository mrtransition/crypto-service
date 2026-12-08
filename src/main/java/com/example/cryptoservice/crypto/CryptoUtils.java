package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * 编码与随机数工具。所有随机数均来自 {@link SecureRandom}（CSPRNG）。
 */
public final class CryptoUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private CryptoUtils() {
    }

    public static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        SECURE_RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static SecureRandom secureRandom() {
        return SECURE_RANDOM;
    }

    public static byte[] utf8(String value) {
        return value == null ? null : value.getBytes(StandardCharsets.UTF_8);
    }

    public static String toBase64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    /**
     * 解码 Base64，兼容 PEM 头尾、换行以及 URL-safe Base64。
     */
    public static byte[] fromBase64(String value) {
        if (value == null) {
            return null;
        }
        String normalized = value
                .replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(normalized);
        } catch (IllegalArgumentException first) {
            try {
                return Base64.getUrlDecoder().decode(normalized);
            } catch (IllegalArgumentException second) {
                throw new CryptoException("Base64 解码失败");
            }
        }
    }

    public static String toHex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX[v >>> 4];
            chars[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(chars);
    }

    public static byte[] fromHex(String hex) {
        if (hex == null || (hex.length() & 1) != 0) {
            throw new CryptoException("十六进制字符串长度不合法");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int high = Character.digit(hex.charAt(i * 2), 16);
            int low = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) {
                throw new CryptoException("十六进制字符串包含非法字符");
            }
            out[i] = (byte) ((high << 4) | low);
        }
        return out;
    }

    public static void require(boolean condition, String message) {
        if (!condition) {
            throw new CryptoException(message);
        }
    }
}
