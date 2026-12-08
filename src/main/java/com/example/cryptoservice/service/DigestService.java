package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.CryptoProviders;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.DigestAlgorithm;
import com.example.cryptoservice.dto.DigestRequest;
import com.example.cryptoservice.dto.DigestResponse;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 摘要：SHA-256/384/512、SHA-3、SM3。MD5/SHA-1 由策略层直接拒绝。
 */
@Service
public class DigestService {

    private final AlgorithmPolicy policy;

    public DigestService(AlgorithmPolicy policy) {
        this.policy = policy;
    }

    public DigestResponse digest(DigestRequest request) {
        DigestAlgorithm algorithm = DigestAlgorithm.from(policy.check(request.getAlgorithm()));
        try {
            MessageDigest digest = MessageDigest.getInstance(algorithm.getJceName(), CryptoProviders.BC);
            byte[] result = digest.digest(request.getData().getBytes(StandardCharsets.UTF_8));
            return new DigestResponse(algorithm.getId(), CryptoUtils.toHex(result), CryptoUtils.toBase64(result));
        } catch (Exception e) {
            throw new CryptoException("摘要计算失败: " + e.getMessage(), e);
        }
    }
}
