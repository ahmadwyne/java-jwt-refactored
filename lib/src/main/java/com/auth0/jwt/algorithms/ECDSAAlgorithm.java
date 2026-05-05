package com.auth0.jwt.algorithms;

import com.auth0.jwt.exceptions.SignatureVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.ECDSAKeyProvider;

import java.math.BigInteger;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;

/**
 * Subclass representing an Elliptic Curve signing algorithm
 * <p>
 * This class is thread-safe.
 */
class ECDSAAlgorithm extends AsymmetricAlgorithm<ECPublicKey, ECPrivateKey> {

    private final CurveParams curveParams;

    //Visible for testing
    ECDSAAlgorithm(CryptoHelper crypto, String id, String algorithm, CurveParams curveParams, ECDSAKeyProvider keyProvider)
            throws IllegalArgumentException {
        super(crypto, id, algorithm, keyProvider);
        this.curveParams = curveParams;
    }

    ECDSAAlgorithm(String id, String algorithm, CurveParams curveParams, ECDSAKeyProvider keyProvider)
            throws IllegalArgumentException {
        this(new CryptoHelper(), id, algorithm, curveParams, keyProvider);
    }

    @Override
    public void verify(DecodedJWT jwt) throws SignatureVerificationException {
        try {
            byte[] signatureBytes = Base64.getUrlDecoder().decode(jwt.getSignature());
            ECPublicKey publicKey = keyProvider.getPublicKeyById(jwt.getKeyId());
            if (publicKey == null) {
                throw new IllegalStateException("The given Public Key is null.");
            }
            validateSignatureStructure(signatureBytes, publicKey);
            boolean valid = crypto.verifySignatureFor(
                    getJcaAlgorithmName(), publicKey, jwt.getHeader(), jwt.getPayload(), JOSEToDER(signatureBytes));

            if (!valid) {
                throw new SignatureVerificationException(this);
            }
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException
                | IllegalStateException | IllegalArgumentException e) {
            throw new SignatureVerificationException(this, e);
        }
    }

    @Override
    protected byte[] doSign(ECPrivateKey privateKey, byte[] headerBytes, byte[] payloadBytes)
            throws NoSuchAlgorithmException, SignatureException, InvalidKeyException {
        return DERToJOSE(crypto.createSignatureFor(getJcaAlgorithmName(), privateKey, headerBytes, payloadBytes));
    }

    @Override
    protected byte[] doSign(ECPrivateKey privateKey, byte[] contentBytes)
            throws NoSuchAlgorithmException, SignatureException, InvalidKeyException {
        return DERToJOSE(crypto.createSignatureFor(getJcaAlgorithmName(), privateKey, contentBytes));
    }

    //Visible for testing
    byte[] DERToJOSE(byte[] derSignature) throws SignatureException {
        // DER Structure: http://crypto.stackexchange.com/a/1797
        boolean derEncoded = derSignature[0] == 0x30 && derSignature.length != curveParams.componentSize * 2;
        if (!derEncoded) {
            throw new SignatureException("Invalid DER signature format.");
        }

        final byte[] joseSignature = new byte[curveParams.componentSize * 2];

        // offset lands on the first 0x02 tag (content start)
        int offset = derSignature.length - readDerLength(derSignature, 1);

        //Skip 0x02
        offset++;
        byte[] rBytes = readDerInteger(derSignature, offset);
        int rlength = rBytes.length;
        int rpadding = curveParams.componentSize - rlength;
        System.arraycopy(rBytes, Math.max(-rpadding, 0),
                joseSignature, Math.max(rpadding, 0), rlength + Math.min(rpadding, 0));

        //Skip R length byte, R number, and 0x02
        offset += rlength + 2;
        byte[] sBytes = readDerInteger(derSignature, offset);
        int slength = sBytes.length;
        int spadding = curveParams.componentSize - slength;
        System.arraycopy(sBytes, Math.max(-spadding, 0), joseSignature,
                curveParams.componentSize + Math.max(spadding, 0), slength + Math.min(spadding, 0));

        return joseSignature;
    }

    private int readDerLength(byte[] der, int offset) throws SignatureException {
        if (der[offset] == (byte) 0x81) {
            offset++;
        }
        int encodedLength = der[offset++] & 0xff;
        if (encodedLength != der.length - offset) {
            throw new SignatureException("Invalid DER signature format.");
        }
        return encodedLength;
    }

    private byte[] readDerInteger(byte[] der, int offset) throws SignatureException {
        int length = der[offset++];
        if (length > curveParams.componentSize + 1) {
            throw new SignatureException("Invalid DER signature format.");
        }
        byte[] value = new byte[length];
        System.arraycopy(der, offset, value, 0, length);
        return value;
    }

    /**
     * Added check for extra protection against CVE-2022-21449.
     * This method ensures the signature's structure is as expected.
     *
     * @param joseSignature is the signature from the JWT
     * @param publicKey     public key used to verify the JWT
     * @throws SignatureException if the signature's structure is not as per expectation
     */
    // Visible for testing
    void validateSignatureStructure(byte[] joseSignature, ECPublicKey publicKey) throws SignatureException {
        // check signature length, moved this check from JOSEToDER method
        if (joseSignature.length != curveParams.componentSize * 2) {
            throw new SignatureException("Invalid JOSE signature format.");
        }

        if (isAllZeros(joseSignature)) {
            throw new SignatureException("Invalid signature format.");
        }

        // get R
        byte[] rBytes = new byte[curveParams.componentSize];
        System.arraycopy(joseSignature, 0, rBytes, 0, curveParams.componentSize);
        if (isAllZeros(rBytes)) {
            throw new SignatureException("Invalid signature format.");
        }

        // get S
        byte[] sBytes = new byte[curveParams.componentSize];
        System.arraycopy(joseSignature, curveParams.componentSize, sBytes, 0, curveParams.componentSize);
        if (isAllZeros(sBytes)) {
            throw new SignatureException("Invalid signature format.");
        }

        //moved this check from JOSEToDER method
        if (!hasValidComponentLength(rBytes, curveParams.componentSize)
                || !hasValidComponentLength(sBytes, curveParams.componentSize)) {
            throw new SignatureException("Invalid JOSE signature format.");
        }

        BigInteger order = publicKey.getParams().getOrder();
        BigInteger r = new BigInteger(1, rBytes);
        BigInteger s = new BigInteger(1, sBytes);

        // R and S must be less than N
        if (!isWithinCurveOrder(r, order)) {
            throw new SignatureException("Invalid signature format.");
        }

        if (!isWithinCurveOrder(s, order)) {
            throw new SignatureException("Invalid signature format.");
        }
    }

    private boolean isWithinCurveOrder(BigInteger value, BigInteger curveOrder) {
        return curveOrder.compareTo(value) > 0;
    }

    private boolean hasValidComponentLength(byte[] component, int expectedSize) {
        int padding = countPadding(component, 0, component.length);
        int derLength = expectedSize - padding;
        return (2 + derLength) <= 255;
    }

    //Visible for testing
    byte[] JOSEToDER(byte[] joseSignature) throws SignatureException {
        byte[] rPart = new byte[curveParams.componentSize];
        System.arraycopy(joseSignature, 0, rPart, 0, curveParams.componentSize);
        byte[] sPart = new byte[curveParams.componentSize];
        System.arraycopy(joseSignature, curveParams.componentSize, sPart, 0, curveParams.componentSize);

        return assembleDerSequence(extractDerComponent(rPart), extractDerComponent(sPart));
    }

    private byte[] extractDerComponent(byte[] joseComponent) {
        int padding = countPadding(joseComponent, 0, joseComponent.length);
        if (padding < 0) {
            byte[] component = new byte[joseComponent.length + 1];
            component[0] = (byte) 0x00;
            System.arraycopy(joseComponent, 0, component, 1, joseComponent.length);
            return component;
        }
        int length = joseComponent.length - padding;
        byte[] component = new byte[length];
        System.arraycopy(joseComponent, padding, component, 0, length);
        return component;
    }

    private byte[] assembleDerSequence(byte[] rDer, byte[] sDer) {
        int rLength = rDer.length;
        int sLength = sDer.length;
        int length = 2 + rLength + 2 + sLength;

        // DER Structure: http://crypto.stackexchange.com/a/1797
        final byte[] derSignature;
        int offset;
        if (length > 0x7f) {
            derSignature = new byte[3 + length];
            derSignature[1] = (byte) 0x81;
            offset = 2;
        } else {
            derSignature = new byte[2 + length];
            offset = 1;
        }

        derSignature[0] = (byte) 0x30;
        derSignature[offset++] = (byte) (length & 0xff);

        derSignature[offset++] = (byte) 0x02;
        derSignature[offset++] = (byte) rLength;
        System.arraycopy(rDer, 0, derSignature, offset, rLength);
        offset += rLength;

        derSignature[offset++] = (byte) 0x02;
        derSignature[offset++] = (byte) sLength;
        System.arraycopy(sDer, 0, derSignature, offset, sLength);

        return derSignature;
    }

    private boolean isAllZeros(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private int countPadding(byte[] bytes, int fromIndex, int toIndex) {
        int padding = 0;
        while (fromIndex + padding < toIndex && bytes[fromIndex + padding] == 0) {
            padding++;
        }
        return (bytes[fromIndex + padding] & 0xff) > 0x7f ? padding - 1 : padding;
    }

    //Visible for testing
    static ECDSAKeyProvider providerForKeys(final ECPublicKey publicKey, final ECPrivateKey privateKey) {
        if (publicKey == null && privateKey == null) {
            throw new IllegalArgumentException("Both provided Keys cannot be null.");
        }
        return new ECDSAKeyProvider() {
            @Override
            public ECPublicKey getPublicKeyById(String keyId) {
                return publicKey;
            }

            @Override
            public ECPrivateKey getPrivateKey() {
                return privateKey;
            }

            @Override
            public String getPrivateKeyId() {
                return null;
            }
        };
    }
}
