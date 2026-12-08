package com.example.cryptoservice.service;

import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.dto.RandomRequest;
import com.example.cryptoservice.dto.RandomResponse;
import org.springframework.stereotype.Service;

/**
 * 密码学安全随机数。用于 IV、nonce、盐、临时密钥。
 */
@Service
public class RandomService {

    public RandomResponse random(RandomRequest request) {
        byte[] bytes = CryptoUtils.randomBytes(request.getLength());
        return new RandomResponse(bytes.length, CryptoUtils.toBase64(bytes), CryptoUtils.toHex(bytes));
    }
}
