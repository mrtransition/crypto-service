package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.KeyResolver;
import com.example.cryptoservice.crypto.SymmetricAlgorithm;
import com.example.cryptoservice.dto.SymmetricDecryptRequest;
import com.example.cryptoservice.dto.SymmetricDecryptResponse;
import com.example.cryptoservice.dto.SymmetricEncryptRequest;
import com.example.cryptoservice.dto.SymmetricEncryptResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;

/**
 * AEAD 对称加解密：AES-GCM、SM4-GCM、ChaCha20-Poly1305。
 * 密文输出为 ciphertext || tag 的 Base64。
 */
@Slf4j
@Service
public class SymmetricCryptoService {

    private static final int NONCE_LENGTH = 12;
    private static final int TAG_BITS = 128;

    private final AlgorithmPolicy policy;
    private final KeyResolver keyResolver;

    public SymmetricCryptoService(AlgorithmPolicy policy, KeyResolver keyResolver) {
        this.policy = policy;
        this.keyResolver = keyResolver;
    }

    public SymmetricEncryptResponse encrypt(SymmetricEncryptRequest request) {
        SymmetricAlgorithm algorithm = resolve(request.getAlgorithm());
        byte[] key = keyResolver.resolveSecret(request.getKeyId(), request.getKey(),
                algorithm.getKeyType(), algorithm.getKeyLength());
        byte[] iv = request.getIv() == null || request.getIv().trim().isEmpty()
                ? CryptoUtils.randomBytes(NONCE_LENGTH)
                : CryptoUtils.fromBase64(request.getIv());
        requireNonce(iv);
        byte[] aad = request.getAad() == null ? null : request.getAad().getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = encrypt(algorithm, key, iv, aad,
                request.getPlaintext().getBytes(StandardCharsets.UTF_8));
        return new SymmetricEncryptResponse(algorithm.getId(), request.getKeyId(),
                CryptoUtils.toBase64(iv), request.getAad(), CryptoUtils.toBase64(ciphertext));
    }

    public SymmetricDecryptResponse decrypt(SymmetricDecryptRequest request) {
        SymmetricAlgorithm algorithm = resolve(request.getAlgorithm());
        byte[] key = keyResolver.resolveSecret(request.getKeyId(), request.getKey(),
                algorithm.getKeyType(), algorithm.getKeyLength());
        byte[] iv = CryptoUtils.fromBase64(request.getIv());
        requireNonce(iv);
        byte[] aad = request.getAad() == null ? null : request.getAad().getBytes(StandardCharsets.UTF_8);
        byte[] plaintext = decrypt(algorithm, key, iv, aad, CryptoUtils.fromBase64(request.getCiphertext()));
        return new SymmetricDecryptResponse(algorithm.getId(), request.getKeyId(),
                new String(plaintext, StandardCharsets.UTF_8));
    }

    public byte[] encrypt(SymmetricAlgorithm algorithm, byte[] key, byte[] iv, byte[] aad, byte[] plaintext) {
        try {
            Cipher cipher = Cipher.getInstance(algorithm.getTransformation(), algorithm.getProvider());
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, algorithm.getKeyAlgorithm()), parameter(algorithm, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("对称加密失败: " + e.getMessage(), e);
        }
    }

    public byte[] decrypt(SymmetricAlgorithm algorithm, byte[] key, byte[] iv, byte[] aad, byte[] ciphertext) {
        try {
            Cipher cipher = Cipher.getInstance(algorithm.getTransformation(), algorithm.getProvider());
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, algorithm.getKeyAlgorithm()), parameter(algorithm, iv));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("对称解密失败：密钥、IV、AAD 不匹配或密文已被篡改", e);
        }
    }

    private AlgorithmParameterSpec parameter(SymmetricAlgorithm algorithm, byte[] iv) {
        return algorithm.isGcm() ? new GCMParameterSpec(TAG_BITS, iv) : new IvParameterSpec(iv);
    }

    private SymmetricAlgorithm resolve(String algorithmId) {
        return SymmetricAlgorithm.from(policy.check(algorithmId));
    }

    private void requireNonce(byte[] iv) {
        if (iv.length != NONCE_LENGTH) {
            throw new CryptoException("IV/Nonce 必须为 12 字节");
        }
    }
}
