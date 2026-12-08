package com.example.cryptoservice.crypto;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.config.CryptoProperties;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * 算法白名单/黑名单策略。业务调用方不能通过请求参数绕过被禁用算法。
 */
@Component
public class AlgorithmPolicy {

    /**
     * 文档中明确禁止新增使用的算法及其常见别名。
     */
    private static final Set<String> DENIED = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "DES", "DESEDE", "TRIPLEDES", "3DES", "DES-EDE3",
            "RC4", "ARCFOUR",
            "AES-ECB", "AES/ECB/PKCS5PADDING", "AES/ECB/NOPADDING",
            "AES-CBC", "AES/CBC/PKCS5PADDING",
            "RSA-PKCS1", "RSA-PKCS1-V1.5", "RSA/ECB/PKCS1PADDING",
            "MD5", "SHA-1", "SHA1",
            "HMAC-MD5", "HMACMD5", "HMAC-SHA1", "HMACSHA1"
    )));

    private final Set<String> allowed;
    private final boolean allowInlineKeys;

    public AlgorithmPolicy(CryptoProperties properties) {
        this.allowed = properties.getPolicy().getAllowedAlgorithms().stream()
                .filter(a -> a != null && !a.trim().isEmpty())
                .map(AlgorithmPolicy::normalize)
                .collect(Collectors.toCollection(LinkedHashSet::new));
        this.allowInlineKeys = properties.getPolicy().isAllowInlineKeys();
    }

    public boolean isInlineKeyAllowed() {
        return allowInlineKeys;
    }

    /**
     * 校验算法是否可用，返回归一化后的算法 ID。
     */
    public String check(String algorithm) {
        if (algorithm == null || algorithm.trim().isEmpty()) {
            throw new CryptoException("算法不能为空");
        }
        String normalized = normalize(algorithm);
        if (DENIED.contains(normalized)) {
            throw new CryptoException("算法 " + algorithm + " 已被策略禁止使用");
        }
        if (!allowed.isEmpty() && !allowed.contains(normalized)) {
            throw new CryptoException("算法 " + algorithm + " 不在服务白名单中");
        }
        return normalized;
    }

    public static String normalize(String algorithm) {
        return algorithm.trim().toUpperCase().replace('_', '-');
    }
}
