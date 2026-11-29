import org.allbasket.abc.algorithms.*;

final class Checks {
    public static void main(String[] args) throws Exception {
        Matrix.run(new Matrix.Sdk[] {
            Matrix.cipher("aes128-cfb8", Aes128Cfb8::seal, Aes128Cfb8::open),
            Matrix.cipher("aes192-cfb8", Aes192Cfb8::seal, Aes192Cfb8::open),
            Matrix.cipher("aes256-cfb8", Aes256Cfb8::seal, Aes256Cfb8::open),
            Matrix.cipher("aes128-cfb128", Aes128Cfb128::seal, Aes128Cfb128::open),
            Matrix.cipher("aes192-cfb128", Aes192Cfb128::seal, Aes192Cfb128::open),
            Matrix.cipher("aes256-cfb128", Aes256Cfb128::seal, Aes256Cfb128::open),
            Matrix.cipher("aes128-ofb", Aes128Ofb::seal, Aes128Ofb::open),
            Matrix.cipher("aes192-ofb", Aes192Ofb::seal, Aes192Ofb::open),
            Matrix.cipher("aes256-ofb", Aes256Ofb::seal, Aes256Ofb::open),
            Matrix.cipher("aes128-cbc-cs1", Aes128CbcCs1::seal, Aes128CbcCs1::open),
            Matrix.cipher("aes192-cbc-cs1", Aes192CbcCs1::seal, Aes192CbcCs1::open),
            Matrix.cipher("aes256-cbc-cs1", Aes256CbcCs1::seal, Aes256CbcCs1::open),
            Matrix.cipher("aes128-cbc-cs2", Aes128CbcCs2::seal, Aes128CbcCs2::open),
            Matrix.cipher("aes192-cbc-cs2", Aes192CbcCs2::seal, Aes192CbcCs2::open),
            Matrix.cipher("aes256-cbc-cs2", Aes256CbcCs2::seal, Aes256CbcCs2::open),
            Matrix.cipher("aes128-cbc-cs3", Aes128CbcCs3::seal, Aes128CbcCs3::open),
            Matrix.cipher("aes192-cbc-cs3", Aes192CbcCs3::seal, Aes192CbcCs3::open),
            Matrix.cipher("aes256-cbc-cs3", Aes256CbcCs3::seal, Aes256CbcCs3::open),
            Matrix.mac("aes128-gmac", Aes128Gmac::authenticate, Aes128Gmac::verify),
            Matrix.mac("aes192-gmac", Aes192Gmac::authenticate, Aes192Gmac::verify),
            Matrix.mac("aes256-gmac", Aes256Gmac::authenticate, Aes256Gmac::verify),
        }, args, "Java");
    }
}
