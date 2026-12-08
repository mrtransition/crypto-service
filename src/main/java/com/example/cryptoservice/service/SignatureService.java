package com.example.cryptoservice.service;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.AlgorithmPolicy;
import com.example.cryptoservice.crypto.CryptoProviders;
import com.example.cryptoservice.crypto.CryptoUtils;
import com.example.cryptoservice.crypto.KeyResolver;
import com.example.cryptoservice.crypto.SignatureAlgorithm;
import com.example.cryptoservice.dto.SignRequest;
import com.example.cryptoservice.dto.SignResponse;
import com.example.cryptoservice.dto.VerifyRequest;
import com.example.cryptoservice.dto.VerifyResponse;
import org.bouncycastle.jcajce.spec.SM2ParameterSpec;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;

/**
 * 签名验签：RSA-PSS(SHA-256)、ECDSA(P-256/SHA-256)、Ed25519、SM2。
 */
@Service
public class SignatureService {

    private static final PSSParameterSpec PSS_SHA256 = new PSSParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
    private static final SM2ParameterSpec SM2_DEFAULT_ID =
            new SM2ParameterSpec("1234567812345678".getBytes(StandardCharsets.UTF_8));

    private final AlgorithmPolicy policy;
    private final KeyResolver keyResolver;

    public SignatureService(AlgorithmPolicy policy, KeyResolver keyResolver) {
        this.policy = policy;
        this.keyResolver = keyResolver;
    }

    public SignResponse sign(SignRequest request) {
        SignatureAlgorithm algorithm = resolve(request.getAlgorithm());
        PrivateKey privateKey = keyResolver.resolvePrivateKey(request.getKeyId(), request.getPrivateKey(),
                algorithm.getKeyType());
        try {
            Signature signature = create(algorithm);
            signature.initSign(privateKey, CryptoUtils.secureRandom());
            signature.update(request.getData().getBytes(StandardCharsets.UTF_8));
            return new SignResponse(algorithm.getId(), request.getKeyId(),
                    CryptoUtils.toBase64(signature.sign()));
        } catch (Exception e) {
            throw new CryptoException("签名失败: " + e.getMessage(), e);
        }
    }

    public VerifyResponse verify(VerifyRequest request) {
        SignatureAlgorithm algorithm = resolve(request.getAlgorithm());
        PublicKey publicKey = keyResolver.resolvePublicKey(request.getKeyId(), request.getPublicKey(),
                algorithm.getKeyType());
        try {
            Signature signature = create(algorithm);
            signature.initVerify(publicKey);
            signature.update(request.getData().getBytes(StandardCharsets.UTF_8));
            boolean valid = signature.verify(CryptoUtils.fromBase64(request.getSignature()));
            return new VerifyResponse(algorithm.getId(), request.getKeyId(), valid);
        } catch (Exception e) {
            // 签名格式错误同样视为验签失败，避免向调用方泄露内部细节
            return new VerifyResponse(algorithm.getId(), request.getKeyId(), false);
        }
    }

    private Signature create(SignatureAlgorithm algorithm) throws Exception {
        switch (algorithm) {
            case RSA_PSS_SHA256: {
                Signature signature = Signature.getInstance("RSASSA-PSS", CryptoProviders.BC);
                signature.setParameter(PSS_SHA256);
                return signature;
            }
            case ECDSA_SHA256:
                return Signature.getInstance("SHA256withECDSA", CryptoProviders.BC);
            case ED25519:
                return Signature.getInstance("Ed25519", CryptoProviders.BC);
            case SM2_SIGN: {
                Signature signature = Signature.getInstance("SM3withSM2", CryptoProviders.BC);
                signature.setParameter(SM2_DEFAULT_ID);
                return signature;
            }
            default:
                throw new CryptoException("不支持的签名算法: " + algorithm);
        }
    }

    private SignatureAlgorithm resolve(String algorithmId) {
        return SignatureAlgorithm.from(policy.check(algorithmId));
    }
}
