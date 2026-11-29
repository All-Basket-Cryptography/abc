import org.allbasket.abc.algorithms.*;

public final class Checks {
    public static void main(String[] args) throws Exception {
        Matrix.run(args, new Matrix.Verification[] {
            Rsa2048Pkcs1Sha256::verify,
            Rsa2048Pkcs1Sha384::verify,
            Rsa2048Pkcs1Sha512::verify,
            Rsa2048PssSha256::verify,
            Rsa2048PssSha384::verify,
            Rsa2048PssSha512::verify,
            Rsa3072Pkcs1Sha256::verify,
            Rsa3072Pkcs1Sha384::verify,
            Rsa3072Pkcs1Sha512::verify,
            Rsa3072PssSha256::verify,
            Rsa3072PssSha384::verify,
            Rsa3072PssSha512::verify,
            Rsa4096Pkcs1Sha256::verify,
            Rsa4096PssSha512::verify,
            EcdsaP384Sha256::verify,
            EcdsaP384Sha384::verify,
            EcdsaP384Sha512::verify,
            EcdsaP521Sha512::verify,
            EcdsaSecp256k1Sha256::verify,
            EcdsaP256Sha384::verify,
        });
    }
}
