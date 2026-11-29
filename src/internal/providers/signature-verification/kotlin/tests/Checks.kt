import org.allbasket.abc.algorithms.kotlin.*

fun main(args: Array<String>) {
    Matrix.run(args, arrayOf<Matrix.Verification>(
        Matrix.Verification(Rsa2048Pkcs1Sha256::verify),
        Matrix.Verification(Rsa2048Pkcs1Sha384::verify),
        Matrix.Verification(Rsa2048Pkcs1Sha512::verify),
        Matrix.Verification(Rsa2048PssSha256::verify),
        Matrix.Verification(Rsa2048PssSha384::verify),
        Matrix.Verification(Rsa2048PssSha512::verify),
        Matrix.Verification(Rsa3072Pkcs1Sha256::verify),
        Matrix.Verification(Rsa3072Pkcs1Sha384::verify),
        Matrix.Verification(Rsa3072Pkcs1Sha512::verify),
        Matrix.Verification(Rsa3072PssSha256::verify),
        Matrix.Verification(Rsa3072PssSha384::verify),
        Matrix.Verification(Rsa3072PssSha512::verify),
        Matrix.Verification(Rsa4096Pkcs1Sha256::verify),
        Matrix.Verification(Rsa4096PssSha512::verify),
        Matrix.Verification(EcdsaP384Sha256::verify),
        Matrix.Verification(EcdsaP384Sha384::verify),
        Matrix.Verification(EcdsaP384Sha512::verify),
        Matrix.Verification(EcdsaP521Sha512::verify),
        Matrix.Verification(EcdsaSecp256k1Sha256::verify),
        Matrix.Verification(EcdsaP256Sha384::verify),
    ))
}
