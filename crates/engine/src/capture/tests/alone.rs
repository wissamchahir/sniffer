use std::io;

#[test]
#[ignore = "runs in a child process, started by the test that removes a recording beside it"]
fn waits_until_its_input_ends() {
    io::copy(&mut io::stdin(), &mut io::sink()).expect("the input ends");
}
