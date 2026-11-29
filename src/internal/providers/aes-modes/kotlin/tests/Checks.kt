import org.allbasket.abc.algorithms.kotlin.*

fun main(args: Array<String>) {
    Matrix.run(args, arrayOf(
        Matrix.Operation(Aes128Cbc::seal, Aes128Cbc::open, null),
        Matrix.Operation(Aes192Cbc::seal, Aes192Cbc::open, null),
        Matrix.Operation(Aes256Cbc::seal, Aes256Cbc::open, null),
        Matrix.Operation(Aes128Ctr::seal, Aes128Ctr::open, null),
        Matrix.Operation(Aes192Ctr::seal, Aes192Ctr::open, null),
        Matrix.Operation(Aes256Ctr::seal, Aes256Ctr::open, null),
        Matrix.Operation(null, null, Aes128Cmac::authenticate),
        Matrix.Operation(null, null, Aes192Cmac::authenticate),
        Matrix.Operation(null, null, Aes256Cmac::authenticate),
        Matrix.Operation(Aes128Siv::seal, Aes128Siv::open, null),
        Matrix.Operation(Aes192Siv::seal, Aes192Siv::open, null),
        Matrix.Operation(Aes256Siv::seal, Aes256Siv::open, null),
        Matrix.Operation(Aes128Kw::seal, Aes128Kw::open, null),
        Matrix.Operation(Aes192Kw::seal, Aes192Kw::open, null),
        Matrix.Operation(Aes256Kw::seal, Aes256Kw::open, null),
        Matrix.Operation(Aes128Kwp::seal, Aes128Kwp::open, null),
        Matrix.Operation(Aes192Kwp::seal, Aes192Kwp::open, null),
        Matrix.Operation(Aes256Kwp::seal, Aes256Kwp::open, null),
        Matrix.Operation(Aes128Xts::seal, Aes128Xts::open, null),
        Matrix.Operation(Aes256Xts::seal, Aes256Xts::open, null),
    ))
}
