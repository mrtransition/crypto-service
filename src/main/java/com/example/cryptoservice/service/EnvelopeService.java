package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.AsymmetricAlgorithm;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.KeyResolver;
import com.example.cryptoservice.crypto.SymmetricAlgorithm;
import com.example.cryptoservice.dto.EnvelopeCreateRequest;
import com.example.cryptoservice.dto.EnvelopeCreateResponse;
import com.example.cryptoservice.dto.EnvelopeOpenRequest;
import com.example.cryptoservice.dto.EnvelopeOpenResponse;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;

/**
 * 数字信封：随机生成一次性数据密钥 -> 对称加密业务数据 -> 非对称加密数据密钥 -> 一并下发。
 */
@Service
public class EnvelopeService {

    private static final int NONCE_LENGTH = 12;

    private final AlgorithmPolicy policy;
    private final KeyResolver keyResolver;
    private final SymmetricCryptoService symmetricCryptoService;
    private final AsymmetricCryptoService asymmetricCryptoService;

    public EnvelopeService(AlgorithmPolicy policy, KeyResolver keyResolver,
                           SymmetricCryptoService symmetricCryptoService,
                           AsymmetricCryptoService asymmetricCryptoService) {
        this.policy = policy;
        this.keyResolver = keyResolver;
        this.symmetricCryptoService = symmetricCryptoService;
        this.asymmetricCryptoService = asymmetricCryptoService;
    }

    public EnvelopeCreateResponse create(EnvelopeCreateRequest request) {
        SymmetricAlgorithm symmetricAlgorithm =
                SymmetricAlgorithm.from(policy.check(request.getSymmetricAlgorithm()));
        AsymmetricAlgorithm keyAlgorithm =
                AsymmetricAlgorithm.from(policy.check(request.getKeyEncryptionAlgorithm()));
        PublicKey publicKey = keyResolver.resolvePublicKey(
                request.getPublicKeyId(), request.getPublicKey(), keyAlgorithm.getKeyType());

        byte[] payload = CryptoUtils.fromBase64(request.getPayload());
        byte[] dataKey = CryptoUtils.randomBytes(symmetricAlgorithm.getKeyLength());
        byte[] iv = CryptoUtils.randomBytes(NONCE_LENGTH);
        byte[] aad = request.getAad() == null ? null : request.getAad().getBytes(StandardCharsets.UTF_8);
        try {
            byte[] ciphertext = symmetricCryptoService.encrypt(symmetricAlgorithm, dataKey, iv, aad, payload);
            byte[] encryptedKey = asymmetricCryptoService.encrypt(keyAlgorithm, publicKey, dataKey);
            return new EnvelopeCreateResponse(
                    symmetricAlgorithm.getId(),
                    keyAlgorithm.getId(),
                    request.getPublicKeyId(),
                    CryptoUtils.toBase64(iv),
                    request.getAad(),
                    CryptoUtils.toBase64(encryptedKey),
                    CryptoUtils.toBase64(ciphertext));
        } finally {
            Arrays.fill(dataKey, (byte) 0);
        }
    }

    public EnvelopeOpenResponse open(EnvelopeOpenRequest request) {
        SymmetricAlgorithm symmetricAlgorithm =
                SymmetricAlgorithm.from(policy.check(request.getSymmetricAlgorithm()));
        AsymmetricAlgorithm keyAlgorithm =
                AsymmetricAlgorithm.from(policy.check(request.getKeyEncryptionAlgorithm()));
        PrivateKey privateKey = keyResolver.resolvePrivateKey(
                request.getPrivateKeyId(), request.getPrivateKey(), keyAlgorithm.getKeyType());

        byte[] dataKey = asymmetricCryptoService.decrypt(keyAlgorithm, privateKey,
                CryptoUtils.fromBase64(request.getEncryptedKey()));
        try {
            if (dataKey.length != symmetricAlgorithm.getKeyLength()) {
                throw new CryptoException("数据密钥长度与对称算法不匹配");
            }
            byte[] iv = CryptoUtils.fromBase64(request.getIv());
            if (iv.length != NONCE_LENGTH) {
                throw new CryptoException("IV 必须为 12 字节");
            }
            byte[] aad = request.getAad() == null ? null : request.getAad().getBytes(StandardCharsets.UTF_8);
            byte[] payload = symmetricCryptoService.decrypt(symmetricAlgorithm, dataKey, iv, aad,
                    CryptoUtils.fromBase64(request.getCiphertext()));
            return new EnvelopeOpenResponse(
                    CryptoUtils.toBase64(payload),
                    symmetricAlgorithm.getId(),
                    keyAlgorithm.getId());
        } finally {
            Arrays.fill(dataKey, (byte) 0);
        }
    }
}
