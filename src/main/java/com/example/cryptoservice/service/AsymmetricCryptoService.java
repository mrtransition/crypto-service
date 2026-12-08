package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.AsymmetricAlgorithm;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.KeyResolver;
import com.example.cryptoservice.dto.AsymmetricDecryptRequest;
import com.example.cryptoservice.dto.AsymmetricDecryptResponse;
import com.example.cryptoservice.dto.AsymmetricEncryptRequest;
import com.example.cryptoservice.dto.AsymmetricEncryptResponse;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;

/**
 * 非对称加密：RSA-OAEP(SHA-256) 与 SM2。仅用于封装小数据（如数字信封中的数据密钥）。
 */
@Service
public class AsymmetricCryptoService {

    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private final AlgorithmPolicy policy;
    private final KeyResolver keyResolver;

    public AsymmetricCryptoService(AlgorithmPolicy policy, KeyResolver keyResolver) {
        this.policy = policy;
        this.keyResolver = keyResolver;
    }

    public AsymmetricEncryptResponse encrypt(AsymmetricEncryptRequest request) {
        AsymmetricAlgorithm algorithm = resolve(request.getAlgorithm());
        PublicKey publicKey = keyResolver.resolvePublicKey(request.getKeyId(), request.getPublicKey(),
                algorithm.getKeyType());
        byte[] ciphertext = encrypt(algorithm, publicKey,
                request.getPlaintext().getBytes(StandardCharsets.UTF_8));
        return new AsymmetricEncryptResponse(algorithm.getId(), request.getKeyId(),
                CryptoUtils.toBase64(ciphertext));
    }

    public AsymmetricDecryptResponse decrypt(AsymmetricDecryptRequest request) {
        AsymmetricAlgorithm algorithm = resolve(request.getAlgorithm());
        PrivateKey privateKey = keyResolver.resolvePrivateKey(request.getKeyId(), request.getPrivateKey(),
                algorithm.getKeyType());
        byte[] plaintext = decrypt(algorithm, privateKey, CryptoUtils.fromBase64(request.getCiphertext()));
        return new AsymmetricDecryptResponse(algorithm.getId(), request.getKeyId(),
                new String(plaintext, StandardCharsets.UTF_8));
    }

    public byte[] encrypt(AsymmetricAlgorithm algorithm, PublicKey publicKey, byte[] plaintext) {
        try {
            if (algorithm == AsymmetricAlgorithm.RSA_OAEP_SHA256) {
                Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_SHA256);
                return cipher.doFinal(plaintext);
            }
            SM2Engine engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
            CipherParameters parameters = PublicKeyFactory.createKey(publicKey.getEncoded());
            engine.init(true, new ParametersWithRandom(parameters, CryptoUtils.secureRandom()));
            return engine.processBlock(plaintext, 0, plaintext.length);
        } catch (GeneralSecurityException | InvalidCipherTextException e) {
            throw new CryptoException("非对称加密失败: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new CryptoException("非对称加密失败: " + e.getMessage(), e);
        }
    }

    public byte[] decrypt(AsymmetricAlgorithm algorithm, PrivateKey privateKey, byte[] ciphertext) {
        try {
            if (algorithm == AsymmetricAlgorithm.RSA_OAEP_SHA256) {
                Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_SHA256);
                return cipher.doFinal(ciphertext);
            }
            SM2Engine engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
            CipherParameters parameters = PrivateKeyFactory.createKey(privateKey.getEncoded());
            engine.init(false, parameters);
            return engine.processBlock(ciphertext, 0, ciphertext.length);
        } catch (GeneralSecurityException | InvalidCipherTextException e) {
            throw new CryptoException("非对称解密失败：私钥不匹配或密文已损坏", e);
        } catch (Exception e) {
            throw new CryptoException("非对称解密失败：私钥不匹配或密文已损坏", e);
        }
    }

    private AsymmetricAlgorithm resolve(String algorithmId) {
        return AsymmetricAlgorithm.from(policy.check(algorithmId));
    }
}
