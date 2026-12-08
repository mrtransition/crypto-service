package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.CryptoProviders;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.PasswordAlgorithm;
import com.example.cryptoservice.dto.PasswordHashRequest;
import com.example.cryptoservice.dto.PasswordHashResponse;
import com.example.cryptoservice.dto.PasswordVerifyRequest;
import com.example.cryptoservice.dto.PasswordVerifyResponse;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * 口令保护：Argon2id（首选）、bcrypt、scrypt、PBKDF2-HMAC-SHA256。
 * 编码串自包含算法、参数、盐和哈希，可直接入库。
 */
@Service
public class PasswordService {

    private static final int DEFAULT_SALT_LENGTH = 16;
    private static final int DEFAULT_HASH_LENGTH = 32;
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final AlgorithmPolicy policy;

    public PasswordService(AlgorithmPolicy policy) {
        this.policy = policy;
    }

    public PasswordHashResponse hash(PasswordHashRequest request) {
        PasswordAlgorithm algorithm = PasswordAlgorithm.from(policy.check(request.getAlgorithm()));
        byte[] salt = request.getSalt() == null || request.getSalt().trim().isEmpty()
                ? CryptoUtils.randomBytes(DEFAULT_SALT_LENGTH)
                : CryptoUtils.fromBase64(request.getSalt());
        byte[] password = request.getPassword().getBytes(StandardCharsets.UTF_8);
        try {
            switch (algorithm) {
                case ARGON2ID:
                    return new PasswordHashResponse(algorithm.getId(), argon2id(password, salt, request));
                case BCRYPT:
                    return new PasswordHashResponse(algorithm.getId(), bcrypt(password, salt, request));
                case SCRYPT:
                    return new PasswordHashResponse(algorithm.getId(), scrypt(password, salt, request));
                case PBKDF2_SHA256:
                    return new PasswordHashResponse(algorithm.getId(), pbkdf2(password, salt, request));
                default:
                    throw new CryptoException("不支持的口令算法: " + algorithm);
            }
        } catch (CryptoException e) {
            throw e;
        } catch (Exception e) {
            throw new CryptoException("口令哈希失败: " + e.getMessage(), e);
        }
    }

    public PasswordVerifyResponse verify(PasswordVerifyRequest request) {
        PasswordAlgorithm algorithm = PasswordAlgorithm.from(policy.check(request.getAlgorithm()));
        boolean valid;
        try {
            switch (algorithm) {
                case ARGON2ID:
                    valid = verifyArgon2id(request.getEncoded(), request.getPassword().getBytes(StandardCharsets.UTF_8));
                    break;
                case BCRYPT:
                    valid = OpenBSDBCrypt.checkPassword(request.getEncoded(), request.getPassword().toCharArray());
                    break;
                case SCRYPT:
                    valid = verifyScrypt(request.getEncoded(), request.getPassword().getBytes(StandardCharsets.UTF_8));
                    break;
                case PBKDF2_SHA256:
                    valid = verifyPbkdf2(request.getEncoded(), request.getPassword().getBytes(StandardCharsets.UTF_8));
                    break;
                default:
                    throw new CryptoException("不支持的口令算法: " + algorithm);
            }
        } catch (CryptoException e) {
            throw e;
        } catch (Exception e) {
            valid = false;
        }
        return new PasswordVerifyResponse(valid);
    }

    private String argon2id(byte[] password, byte[] salt, PasswordHashRequest request) {
        int memoryKb = request.getMemoryKb() == null ? 65536 : request.getMemoryKb();
        int iterations = request.getIterations() == null ? 3 : request.getIterations();
        int parallelism = request.getParallelism() == null ? 1 : request.getParallelism();
        int hashLength = request.getKeyLengthBits() == null ? DEFAULT_HASH_LENGTH * 8 : request.getKeyLengthBits();
        if (memoryKb < 8192) {
            throw new CryptoException("Argon2id 内存开销不得低于 8192 KB");
        }
        if (iterations < 1 || parallelism < 1 || hashLength < 128) {
            throw new CryptoException("Argon2id 参数过弱");
        }
        Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(memoryKb)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] hash = new byte[hashLength / 8];
        generator.generateBytes(password, hash);
        return "$argon2id$v=19$m=" + memoryKb + ",t=" + iterations + ",p=" + parallelism
                + "$" + B64.encodeToString(salt) + "$" + B64.encodeToString(hash);
    }

    private boolean verifyArgon2id(String encoded, byte[] password) {
        String[] parts = encoded.split("\\$");
        if (parts.length != 6 || !"argon2id".equals(parts[1])) {
            return false;
        }
        int memoryKb = 0;
        int iterations = 0;
        int parallelism = 0;
        for (String item : parts[3].split(",")) {
            String[] kv = item.split("=");
            if (kv.length != 2) {
                return false;
            }
            int value = Integer.parseInt(kv[1]);
            switch (kv[0]) {
                case "m":
                    memoryKb = value;
                    break;
                case "t":
                    iterations = value;
                    break;
                case "p":
                    parallelism = value;
                    break;
                default:
                    break;
            }
        }
        byte[] salt = CryptoUtils.fromBase64(parts[4]);
        byte[] expected = CryptoUtils.fromBase64(parts[5]);
        Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(memoryKb)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] actual = new byte[expected.length];
        generator.generateBytes(password, actual);
        return MessageDigest.isEqual(expected, actual);
    }

    private String bcrypt(byte[] password, byte[] salt, PasswordHashRequest request) {
        int cost = request.getCost() == null ? 12 : request.getCost();
        if (cost < 10 || cost > 31) {
            throw new CryptoException("bcrypt cost 建议不低于 10，且不超过 31");
        }
        if (salt.length != 16) {
            throw new CryptoException("bcrypt 盐必须为 16 字节");
        }
        return OpenBSDBCrypt.generate("2a", new String(password, StandardCharsets.UTF_8).toCharArray(), salt, cost);
    }

    private String scrypt(byte[] password, byte[] salt, PasswordHashRequest request) {
        int n = request.getN() == null ? 16384 : request.getN();
        int r = request.getR() == null ? 8 : request.getR();
        int p = request.getP() == null ? 1 : request.getP();
        int hashLength = request.getKeyLengthBits() == null ? DEFAULT_HASH_LENGTH * 8 : request.getKeyLengthBits();
        if (n < 16384 || (n & (n - 1)) != 0 || r < 8 || p < 1) {
            throw new CryptoException("scrypt 参数过弱：N 至少 16384 且为 2 的幂，r 至少 8，p 至少 1");
        }
        byte[] hash = SCrypt.generate(password, salt, n, r, p, hashLength / 8);
        return "$scrypt$N=" + n + ",r=" + r + ",p=" + p
                + "$" + B64.encodeToString(salt) + "$" + B64.encodeToString(hash);
    }

    private boolean verifyScrypt(String encoded, byte[] password) {
        String[] parts = encoded.split("\\$");
        if (parts.length != 5 || !"scrypt".equals(parts[1])) {
            return false;
        }
        int n = 0;
        int r = 0;
        int p = 0;
        for (String item : parts[2].split(",")) {
            String[] kv = item.split("=");
            if (kv.length != 2) {
                return false;
            }
            int value = Integer.parseInt(kv[1]);
            switch (kv[0]) {
                case "N":
                    n = value;
                    break;
                case "r":
                    r = value;
                    break;
                case "p":
                    p = value;
                    break;
                default:
                    break;
            }
        }
        byte[] salt = CryptoUtils.fromBase64(parts[3]);
        byte[] expected = CryptoUtils.fromBase64(parts[4]);
        byte[] actual = SCrypt.generate(password, salt, n, r, p, expected.length);
        return MessageDigest.isEqual(expected, actual);
    }

    private String pbkdf2(byte[] password, byte[] salt, PasswordHashRequest request) throws Exception {
        int iterations = request.getIterations() == null ? 310000 : request.getIterations();
        int hashLength = request.getKeyLengthBits() == null ? DEFAULT_HASH_LENGTH * 8 : request.getKeyLengthBits();
        if (iterations < 100000) {
            throw new CryptoException("PBKDF2 迭代次数建议不低于 100000");
        }
        byte[] hash = pbkdf2(password, salt, iterations, hashLength);
        return "$pbkdf2-sha256$i=" + iterations
                + "$" + B64.encodeToString(salt) + "$" + B64.encodeToString(hash);
    }

    private boolean verifyPbkdf2(String encoded, byte[] password) throws Exception {
        String[] parts = encoded.split("\\$");
        if (parts.length != 5 || !"pbkdf2-sha256".equals(parts[1]) || !parts[2].startsWith("i=")) {
            return false;
        }
        int iterations = Integer.parseInt(parts[2].substring(2));
        byte[] salt = CryptoUtils.fromBase64(parts[3]);
        byte[] expected = CryptoUtils.fromBase64(parts[4]);
        byte[] actual = pbkdf2(password, salt, iterations, expected.length * 8);
        return MessageDigest.isEqual(expected, actual);
    }

    private byte[] pbkdf2(byte[] password, byte[] salt, int iterations, int keyLengthBits) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256", CryptoProviders.BC);
        PBEKeySpec spec = new PBEKeySpec(
                new String(password, StandardCharsets.UTF_8).toCharArray(), salt, iterations, keyLengthBits);
        try {
            return factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }
}
