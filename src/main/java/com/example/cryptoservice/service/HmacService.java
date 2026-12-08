package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.CryptoProviders;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.KeyResolver;
import com.example.cryptoservice.crypto.KeyType;
import com.example.cryptoservice.crypto.MacAlgorithm;
import com.example.cryptoservice.dto.HmacRequest;
import com.example.cryptoservice.dto.HmacResponse;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

/**
 * 消息认证码：HMAC-SHA256 / HMAC-SM3，用于开放平台接口签名与防篡改。
 */
@Service
public class HmacService {

    private final AlgorithmPolicy policy;
    private final KeyResolver keyResolver;

    public HmacService(AlgorithmPolicy policy, KeyResolver keyResolver) {
        this.policy = policy;
        this.keyResolver = keyResolver;
    }

    public HmacResponse hmac(HmacRequest request) {
        MacAlgorithm algorithm = MacAlgorithm.from(policy.check(request.getAlgorithm()));
        byte[] key = keyResolver.resolveSecret(request.getKeyId(), request.getKey(), KeyType.HMAC, 0);
        try {
            Mac mac = Mac.getInstance(algorithm.getJceName(), CryptoProviders.BC);
            mac.init(new SecretKeySpec(key, algorithm.getJceName()));
            byte[] result = mac.doFinal(request.getData().getBytes(StandardCharsets.UTF_8));
            return new HmacResponse(algorithm.getId(), request.getKeyId(),
                    CryptoUtils.toHex(result), CryptoUtils.toBase64(result));
        } catch (Exception e) {
            throw new CryptoException("HMAC 计算失败: " + e.getMessage(), e);
        }
    }
}
