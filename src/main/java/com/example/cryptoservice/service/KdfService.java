package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.CryptoProviders;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.dto.KdfRequest;
import com.example.cryptoservice.dto.KdfResponse;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;

/**
 * 密钥派生：PBKDF2-HMAC-SHA256，使用高熵盐与充足迭代。
 */
@Service
public class KdfService {

    public static final String ALGORITHM = "PBKDF2-SHA256";

    private final AlgorithmPolicy policy;

    public KdfService(AlgorithmPolicy policy) {
        this.policy = policy;
    }

    public KdfResponse derive(KdfRequest request) {
        String algorithm = policy.check(request.getAlgorithm());
        if (!ALGORITHM.equals(algorithm)) {
            throw new CryptoException("密钥派生当前仅支持 " + ALGORITHM);
        }
        byte[] salt = request.getSalt() == null || request.getSalt().trim().isEmpty()
                ? CryptoUtils.randomBytes(16)
                : CryptoUtils.fromBase64(request.getSalt());
        if (salt.length < 16) {
            throw new CryptoException("盐长度不得小于 16 字节");
        }
        int iterations = request.getIterations() == null ? 310000 : request.getIterations();
        int keyLengthBits = request.getKeyLengthBits() == null ? 256 : request.getKeyLengthBits();
        if (iterations < 100000) {
            throw new CryptoException("PBKDF2 迭代次数建议不低于 100000");
        }
        if (keyLengthBits < 128 || keyLengthBits > 1024 || keyLengthBits % 8 != 0) {
            throw new CryptoException("派生密钥长度需为 128~1024 位且为 8 的倍数");
        }
        PBEKeySpec spec = new PBEKeySpec(
                request.getPassword().toCharArray(), salt, iterations, keyLengthBits);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256", CryptoProviders.BC);
            byte[] key = factory.generateSecret(spec).getEncoded();
            return new KdfResponse(ALGORITHM, CryptoUtils.toBase64(key), CryptoUtils.toBase64(salt),
                    iterations, keyLengthBits);
        } catch (Exception e) {
            throw new CryptoException("密钥派生失败: " + e.getMessage(), e);
        } finally {
            spec.clearPassword();
        }
    }
}
