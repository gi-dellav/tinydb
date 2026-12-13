#![no_main]

//! The wire format is the only thing a client controls before authentication:
//! every line the server reads goes through `decode_request`. Nothing here may
//! panic, and anything that decodes must re-encode as exactly one frame that
//! decodes back to the same message.

use libfuzzer_sys::fuzz_target;
use tinydb_proto_lib::{decode_request, decode_response, encode_request, encode_response};

fuzz_target!(|line: &str| {
    if let Ok(req) = decode_request(line) {
        let out = encode_request(&req).expect("a decoded request re-encodes");
        assert_eq!(out.matches('\n').count(), 1, "a frame is one line");
        let back = decode_request(out.trim_end()).expect("our own frame decodes");
        assert_eq!(back.id, req.id);
        assert_eq!(back.op, req.op);
    }
    if let Ok(resp) = decode_response(line) {
        let out = encode_response(&resp).expect("a decoded response re-encodes");
        assert_eq!(out.matches('\n').count(), 1, "a frame is one line");
        let back = decode_response(out.trim_end()).expect("our own frame decodes");
        assert_eq!(back.id, resp.id);
        assert_eq!(back.ok, resp.ok);
    }
});
