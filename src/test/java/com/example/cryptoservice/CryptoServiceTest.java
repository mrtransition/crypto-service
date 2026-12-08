package com.example.cryptoservice;

import com.example.cryptoservice.common.CryptoException;
import com.example.cryptoservice.crypto.CryptoKey;
import com.example.cryptoservice.crypto.KeyRegistry;
import com.example.cryptoservice.crypto.KeyType;
import com.example.cryptoservice.dto.AsymmetricDecryptRequest;
import com.example.cryptoservice.dto.AsymmetricEncryptRequest;
import com.example.cryptoservice.dto.DigestRequest;
import com.example.cryptoservice.dto.EnvelopeCreateRequest;
import com.example.cryptoservice.dto.EnvelopeOpenRequest;
import com.example.cryptoservice.dto.HmacRequest;
import com.example.cryptoservice.dto.KdfRequest;
import com.example.cryptoservice.dto.PasswordHashRequest;
import com.example.cryptoservice.dto.PasswordVerifyRequest;
import com.example.cryptoservice.dto.SignRequest;
import com.example.cryptoservice.dto.SymmetricDecryptRequest;
import com.example.cryptoservice.dto.SymmetricEncryptRequest;
import com.example.cryptoservice.dto.SymmetricEncryptResponse;
import com.example.cryptoservice.dto.VerifyRequest;
import com.example.cryptoservice.service.AsymmetricCryptoService;
import com.example.cryptoservice.service.DigestService;
import com.example.cryptoservice.service.EnvelopeService;
import com.example.cryptoservice.service.HmacService;
import com.example.cryptoservice.service.KdfService;
import com.example.cryptoservice.service.PasswordService;
import com.example.cryptoservice.service.SignatureService;
import com.example.cryptoservice.service.SymmetricCryptoService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
class CryptoServiceTest {

    @Autowired
    private SymmetricCryptoService symmetricCryptoService;

    @Autowired
    private AsymmetricCryptoService asymmetricCryptoService;

    @Autowired
    private SignatureService signatureService;

    @Autowired
    private DigestService digestService;

    @Autowired
    private HmacService hmacService;

    @Autowired
    private PasswordService passwordService;

    @Autowired
    private KdfService kdfService;

    @Autowired
    private EnvelopeService envelopeService;

    @Autowired
    private KeyRegistry keyRegistry;

    @Test
    void aesGcmRoundTripWithAad() {
        roundTrip("AES-GCM-256", "demo-aes-256");
        roundTrip("AES-GCM-128", "demo-aes-128");
    }

    @Test
    void sm4GcmRoundTrip() {
        roundTrip("SM4-GCM", "demo-sm4");
    }

    @Test
    void chacha20Poly1305RoundTrip() {
        roundTrip("CHACHA20-POLY1305", "demo-chacha20");
    }

    private void roundTrip(String algorithm, String keyId) {
        SymmetricEncryptRequest encrypt = new SymmetricEncryptRequest();
        encrypt.setAlgorithm(algorithm);
        encrypt.setKeyId(keyId);
        encrypt.setPlaintext("敏感报文：hello world 123");
        encrypt.setAad("biz-no-0001");
        SymmetricEncryptResponse response = symmetricCryptoService.encrypt(encrypt);

        SymmetricDecryptRequest decrypt = new SymmetricDecryptRequest();
        decrypt.setAlgorithm(algorithm);
        decrypt.setKeyId(keyId);
        decrypt.setCiphertext(response.getCiphertext());
        decrypt.setIv(response.getIv());
        decrypt.setAad("biz-no-0001");
        assertEquals("敏感报文：hello world 123", symmetricCryptoService.decrypt(decrypt).getPlaintext());
    }

    @Test
    void tamperedCiphertextMustFail() {
        SymmetricEncryptRequest request = new SymmetricEncryptRequest();
        request.setAlgorithm("AES-GCM-256");
        request.setKeyId("demo-aes-256");
        request.setPlaintext("data");
        SymmetricEncryptResponse response = symmetricCryptoService.encrypt(request);

        byte[] raw = Base64.getDecoder().decode(response.getCiphertext());
        raw[raw.length - 1] ^= 0x01;
        SymmetricDecryptRequest decrypt = new SymmetricDecryptRequest();
        decrypt.setAlgorithm("AES-GCM-256");
        decrypt.setKeyId("demo-aes-256");
        decrypt.setIv(response.getIv());
        decrypt.setCiphertext(Base64.getEncoder().encodeToString(raw));
        assertThrows(CryptoException.class, () -> symmetricCryptoService.decrypt(decrypt));
    }

    @Test
    void rsaOaepRoundTrip() {
        asymmetricRoundTrip("RSA-OAEP-SHA256", "demo-rsa");
    }

    @Test
    void sm2RoundTrip() {
        asymmetricRoundTrip("SM2", "demo-sm2");
    }

    private void asymmetricRoundTrip(String algorithm, String keyId) {
        AsymmetricEncryptRequest encrypt = new AsymmetricEncryptRequest();
        encrypt.setAlgorithm(algorithm);
        encrypt.setKeyId(keyId);
        encrypt.setPlaintext("一次性数据密钥");
        String ciphertext = asymmetricCryptoService.encrypt(encrypt).getCiphertext();

        AsymmetricDecryptRequest decrypt = new AsymmetricDecryptRequest();
        decrypt.setAlgorithm(algorithm);
        decrypt.setKeyId(keyId);
        decrypt.setCiphertext(ciphertext);
        assertEquals("一次性数据密钥", asymmetricCryptoService.decrypt(decrypt).getPlaintext());
    }

    @Test
    void allSignatureAlgorithms() {
        signAndVerify("RSA-PSS-SHA256", "demo-rsa");
        signAndVerify("ECDSA-SHA256", "demo-ec");
        signAndVerify("ED25519", "demo-ed25519");
        signAndVerify("SM2-SIGN", "demo-sm2");
    }

    private void signAndVerify(String algorithm, String keyId) {
        SignRequest signRequest = new SignRequest();
        signRequest.setAlgorithm(algorithm);
        signRequest.setKeyId(keyId);
        signRequest.setData("order=123&amount=99.00");
        String signature = signatureService.sign(signRequest).getSignature();
        assertNotEquals(0, signature.length());

        VerifyRequest verifyRequest = new VerifyRequest();
        verifyRequest.setAlgorithm(algorithm);
        verifyRequest.setKeyId(keyId);
        verifyRequest.setData("order=123&amount=99.00");
        verifyRequest.setSignature(signature);
        assertTrue(signatureService.verify(verifyRequest).isValid());

        verifyRequest.setData("order=123&amount=100.00");
        assertFalse(signatureService.verify(verifyRequest).isValid());
    }

    @Test
    void sm3KnownVector() {
        DigestRequest request = new DigestRequest();
        request.setAlgorithm("SM3");
        request.setData("abc");
        assertEquals("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
                digestService.digest(request).getHex());
    }

    @Test
    void hmacKnownVector() {
        HmacRequest request = new HmacRequest();
        request.setAlgorithm("HMAC-SHA256");
        request.setKey("SmVmZQ==");
        request.setData("what do ya want for nothing?");
        assertEquals("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                hmacService.hmac(request).getHex());
    }

    @Test
    void hmacSm3Works() {
        HmacRequest request = new HmacRequest();
        request.setAlgorithm("HMAC-SM3");
        request.setKeyId("demo-hmac");
        request.setData("appId=1&nonce=abc");
        assertEquals(64, hmacService.hmac(request).getHex().length());
    }

    @Test
    void sha3DigestWorks() {
        DigestRequest request = new DigestRequest();
        request.setAlgorithm("SHA3-256");
        request.setData("abc");
        assertEquals("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
                digestService.digest(request).getHex());
    }

    @Test
    void generateAndUseImportedKey() {
        CryptoKey key = keyRegistry.generate("test-aes", KeyType.AES, 256);
        assertEquals("test-aes", key.getId());

        SymmetricEncryptRequest encrypt = new SymmetricEncryptRequest();
        encrypt.setAlgorithm("AES-GCM-256");
        encrypt.setKeyId("test-aes");
        encrypt.setPlaintext("custom key");
        SymmetricEncryptResponse response = symmetricCryptoService.encrypt(encrypt);

        SymmetricDecryptRequest decrypt = new SymmetricDecryptRequest();
        decrypt.setAlgorithm("AES-GCM-256");
        decrypt.setKeyId("test-aes");
        decrypt.setIv(response.getIv());
        decrypt.setCiphertext(response.getCiphertext());
        assertEquals("custom key", symmetricCryptoService.decrypt(decrypt).getPlaintext());
    }

    @Test
    void passwordAlgorithms() {
        passwordRoundTrip("BCRYPT", 10, null);
        passwordRoundTrip("ARGON2ID", 1, 8192);
        passwordRoundTrip("SCRYPT", null, null);
        passwordRoundTrip("PBKDF2-SHA256", 100000, null);
    }

    private void passwordRoundTrip(String algorithm, Integer iterations, Integer memoryKb) {
        PasswordHashRequest hash = new PasswordHashRequest();
        hash.setAlgorithm(algorithm);
        hash.setPassword("P@ssw0rd-中文");
        hash.setIterations(iterations);
        hash.setMemoryKb(memoryKb);
        if ("BCRYPT".equals(algorithm)) {
            hash.setCost(10);
        }
        String encoded = passwordService.hash(hash).getEncoded();

        PasswordVerifyRequest verify = new PasswordVerifyRequest();
        verify.setAlgorithm(algorithm);
        verify.setEncoded(encoded);
        verify.setPassword("P@ssw0rd-中文");
        assertTrue(passwordService.verify(verify).isValid());

        verify.setPassword("wrong");
        assertFalse(passwordService.verify(verify).isValid());
    }

    @Test
    void pbkdf2DerivationIsStable() {
        KdfRequest request = new KdfRequest();
        request.setAlgorithm("PBKDF2-SHA256");
        request.setPassword("password");
        request.setSalt(Base64.getEncoder().encodeToString(new byte[16]));
        request.setIterations(100000);
        request.setKeyLengthBits(256);
        String first = kdfService.derive(request).getKey();
        String second = kdfService.derive(request).getKey();
        assertEquals(first, second);
    }

    @Test
    void envelopeWithRsaAndSm2() {
        envelopeRoundTrip("demo-rsa", "RSA-OAEP-SHA256");
        envelopeRoundTrip("demo-sm2", "SM2");
    }

    private void envelopeRoundTrip(String keyId, String keyEncryptionAlgorithm) {
        String payload = Base64.getEncoder().encodeToString("数字信封业务数据".getBytes());
        EnvelopeCreateRequest create = new EnvelopeCreateRequest();
        create.setPayload(payload);
        create.setSymmetricAlgorithm("AES-GCM-256");
        create.setKeyEncryptionAlgorithm(keyEncryptionAlgorithm);
        create.setPublicKeyId(keyId);
        create.setAad("trace-001");
        com.example.cryptoservice.dto.EnvelopeCreateResponse envelope = envelopeService.create(create);

        EnvelopeOpenRequest open = new EnvelopeOpenRequest();
        open.setEncryptedKey(envelope.getEncryptedKey());
        open.setCiphertext(envelope.getCiphertext());
        open.setIv(envelope.getIv());
        open.setSymmetricAlgorithm(envelope.getSymmetricAlgorithm());
        open.setKeyEncryptionAlgorithm(envelope.getKeyEncryptionAlgorithm());
        open.setPrivateKeyId(keyId);
        open.setAad("trace-001");
        assertEquals(payload, envelopeService.open(open).getPayload());
    }

    @Test
    void weakAlgorithmsAreRejected() {
        DigestRequest md5 = new DigestRequest();
        md5.setAlgorithm("MD5");
        md5.setData("abc");
        assertThrows(CryptoException.class, () -> digestService.digest(md5));

        SymmetricEncryptRequest ecb = new SymmetricEncryptRequest();
        ecb.setAlgorithm("AES-ECB");
        ecb.setKeyId("demo-aes-256");
        ecb.setPlaintext("abc");
        assertThrows(CryptoException.class, () -> symmetricCryptoService.encrypt(ecb));
    }
}
