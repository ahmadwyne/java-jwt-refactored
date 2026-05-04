package com.auth0.jwt.algorithms;

import com.auth0.jwt.exceptions.SignatureGenerationException;
import com.auth0.jwt.interfaces.KeyProvider;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;

/**
 * Abstract base for asymmetric (public/private key) signing algorithms.
 * <p>
 * Holds the shared key provider field, enforces the provider null-check,
 * and provides the sign() template methods that handle exception wrapping,
 * delegating the actual cryptographic work to subclass hook methods.
 * <p>
 * This class is thread-safe.
 *
 * @param <U> the public key type
 * @param <R> the private key type
 */
abstract class AsymmetricAlgorithm<U extends PublicKey, R extends PrivateKey> extends Algorithm {

    protected final KeyProvider<U, R> keyProvider;
    protected final CryptoHelper crypto;

    AsymmetricAlgorithm(CryptoHelper crypto, String id, String algorithm, KeyProvider<U, R> keyProvider) {
        super(id, algorithm);
        if (keyProvider == null) {
            throw new IllegalArgumentException("The Key Provider cannot be null.");
        }
        this.keyProvider = keyProvider;
        this.crypto = crypto;
    }

    @Override
    public String getSigningKeyId() {
        return keyProvider.getPrivateKeyId();
    }

    @Override
    public final byte[] sign(byte[] headerBytes, byte[] payloadBytes) throws SignatureGenerationException {
        try {
            R privateKey = keyProvider.getPrivateKey();
            if (privateKey == null) {
                throw new IllegalStateException("The given Private Key is null.");
            }
            return doSign(privateKey, headerBytes, payloadBytes);
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException | IllegalStateException e) {
            throw new SignatureGenerationException(this, e);
        }
    }

    @Override
    public final byte[] sign(byte[] contentBytes) throws SignatureGenerationException {
        try {
            R privateKey = keyProvider.getPrivateKey();
            if (privateKey == null) {
                throw new IllegalStateException("The given Private Key is null.");
            }
            return doSign(privateKey, contentBytes);
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException | IllegalStateException e) {
            throw new SignatureGenerationException(this, e);
        }
    }

    protected abstract byte[] doSign(R privateKey, byte[] headerBytes, byte[] payloadBytes)
            throws NoSuchAlgorithmException, SignatureException, InvalidKeyException;

    protected abstract byte[] doSign(R privateKey, byte[] contentBytes)
            throws NoSuchAlgorithmException, SignatureException, InvalidKeyException;
}
