-module(webauthn_fixtures).

-export([registration/0, vector/1, challenge/1]).

%% W3C WebAuthn Level 3 section 16.2. ES256, no attestation, UP without UV.
registration() ->
    Client = binary:decode_hex(<<"7b2274797065223a22776562617574686e2e637265617465222c226368616c6c"
        "656e6765223a22414d4d507434557878475453746e6364713431375944774246"
        "6938767049612d7077386f4f755657345441222c226f726967696e223a226874"
        "7470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e22"
        "3a66616c73652c22657874726144617461223a22636c69656e74446174614a53"
        "4f4e206d617920626520657874656e6465642077697468206164646974696f6e"
        "616c206669656c647320696e20746865206675747572652c2073756368206173"
        "20746869733a20426b5165446a646354427258426941774a544c453551227d">>),
    Expected = #{challenge => binary:decode_hex(<<"00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130">>),
                 rp_id => <<"example.org">>, origins => [<<"https://example.org">>]},
    Object = binary:decode_hex(<<"a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfab"
        "c37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b55900"
        "0000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70"
        "189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820af"
        "efa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df6122"
        "5820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b"
        "9220">>),
    Id = binary:decode_hex(<<"f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4">>),
    {#{type => <<"public-key">>, raw_id => Id, client_data_json => Client,
       attestation_object => Object}, Expected#{ceremony => registration, user_handle => <<"opaque-user-id">>, algorithms => [-7, -257]}}.

challenge(Algorithm) ->
    case Algorithm of
        es256 -> <<"39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408">>;
        rs256 -> <<"295f59f5fa8fe62c5aca9e27626c78c8da376ae6d8cd2dd29aebad601e1bc4c5">>
    end.

%% WebAuthn Level 3 sections 16.2 and 16.10. Only the credential public
%% keys and authentication inputs are needed from the published vectors.
vector(es256) ->
    Key = binary:decode_hex(<<"a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062e"
        "b249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12c"
        "c68ed73290af2e2664796b9220">>),
    Auth = binary:decode_hex(<<"bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b5"
        "1900000000">>),
    Client = binary:decode_hex(<<"7b2274797065223a22776562617574686e2e676574222c226368616c6c656e67"
        "65223a224f63446e55685158756c5455506f334a5558543049393770767a7a59"
        "425039745a63685879617630314167222c226f726967696e223a226874747073"
        "3a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a6661"
        "6c73657d">>),
    Signature = binary:decode_hex(<<"3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a877802"
        "18deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f9372"
        "95ea13653e331e87">>),
    {Key, Auth, Client, Signature};
vector(rs256) ->
    Key = binary:decode_hex(<<"a4010303390100205901b403ffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "fffffffffffffffffffffff7ffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000121"
        "43010001">>),
    Auth = binary:decode_hex(<<"bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b5"
        "1900000000">>),
    Client = binary:decode_hex(<<"7b2274797065223a22776562617574686e2e676574222c226368616c6c656e67"
        "65223a224b56395a39667150356978617970346e596d7834794e6f3361756259"
        "7a5333536d75757459423462784d55222c226f726967696e223a226874747073"
        "3a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a6661"
        "6c73657d">>),
    Signature = binary:decode_hex(<<"01063d52d7c39b4d432fc7063c5d93e582bdcb16889cd71f888d67d880ea730a"
        "428498d3bc8e1ee11f2b1ecbe6c292b118c55ffaaddefa8cad0a54dd137c51f1"
        "eec673f1bb6c4d1789d6826a222b22d0f585fc901fdc933212e579d199b89d67"
        "2aa44891333e6a1355536025e82b25590256c3538229b55737083b2f6b9377e4"
        "9e2472f11952f79fdd0da180b5ffd901b4049a8f081bb40711bef76c62aed943"
        "571f2d0575304cb549d68d8892f95086a30f93716aee818f8dc06e96c0d5e0ed"
        "4cfa9fd8773d90464b68cf140f7986666ff9c9e3302acd0535d60d769f465e2a"
        "b57ef8aabc89fccfef7ba32a64154a8b3d26be2298f470b8cc5377dbe3dfd4b0"
        "b45f8f01e63bde6cfc76b62771f9b70aa27cf40152cad93aa5acd784fd4b90f6"
        "76e2ea828d0bf2400aebbaae4153e5838f537f88b6228346782a93a899be66ec"
        "77de45b3efcf311da6321c92e6b0cd11bfe653bf3e98cee8e341f02d67dbb6f9"
        "c98d9e8178090cfb5b70fbc6d541599ac794ae2f1d4de1286ec8de8c2daf7b1d"
        "15c8438e90d924df5c19045220a4c8438c1b979bbe016cf3d0eeec23c3999d48"
        "82cc645b776de930756612cdc6dd398160ff02a6">>),
    {Key, Auth, Client, Signature}.
