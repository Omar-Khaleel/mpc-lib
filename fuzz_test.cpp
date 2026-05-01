#include <iostream>
#include <vector>
#include <memory>
#include <string.h>
#include <cstdint>
#include <iomanip>

extern "C" {
#include "crypto/paillier/paillier.h"
#include "crypto/commitments/ring_pedersen.h"
#include "crypto/paillier_commitment/paillier_commitment.h"
}

using namespace std;

std::vector<std::vector<uint8_t>> generate_mutations(const std::vector<uint8_t>& valid) {
    std::vector<std::vector<uint8_t>> mutations;

    // empty
    mutations.push_back({});

    // 1 byte
    mutations.push_back({0x00});
    mutations.push_back({0xff});

    // truncated valid buffer at every boundary if cheap
    for (size_t i = 1; i < valid.size(); i++) {
        mutations.push_back(std::vector<uint8_t>(valid.begin(), valid.begin() + i));
    }

    // append garbage
    auto append = valid;
    append.push_back(0x41);
    append.push_back(0x42);
    mutations.push_back(append);

    // prepend garbage
    auto prepend = valid;
    prepend.insert(prepend.begin(), 0x41);
    prepend.insert(prepend.begin(), 0x42);
    mutations.push_back(prepend);

    // random 32/64/256/1024 bytes
    auto rand_buf = [](size_t s) {
        std::vector<uint8_t> r(s);
        for(size_t i=0; i<s; i++) r[i] = rand() % 256;
        return r;
    };
    mutations.push_back(rand_buf(32));
    mutations.push_back(rand_buf(64));
    mutations.push_back(rand_buf(256));
    mutations.push_back(rand_buf(1024));

    // very large buffer
    mutations.push_back(rand_buf(1024 * 1024));

    return mutations;
}

void test_paillier_deserialize(const std::vector<std::vector<uint8_t>>& mutations) {
    std::cout << "Target: paillier_public_key_deserialize\n";
    for (size_t i = 0; i < mutations.size(); i++) {
        const auto& m = mutations[i];
        paillier_public_key_t* pub = paillier_public_key_deserialize(m.data(), m.size());
        if (pub) {
            paillier_free_public_key(pub);
            std::cout << "  Size " << m.size() << " - Accepted\n";
        } else {
            std::cout << "  Size " << m.size() << " - Rejected\n";
        }
    }
    std::cout << "Finished paillier_public_key_deserialize\n\n";
}

void test_ring_pedersen_deserialize(const std::vector<std::vector<uint8_t>>& mutations) {
    std::cout << "Target: ring_pedersen_public_deserialize\n";
    for (size_t i = 0; i < mutations.size(); i++) {
        const auto& m = mutations[i];
        ring_pedersen_public_t* pub = ring_pedersen_public_deserialize(m.data(), m.size());
        if (pub) {
            ring_pedersen_free_public(pub);
            std::cout << "  Size " << m.size() << " - Accepted\n";
        } else {
            std::cout << "  Size " << m.size() << " - Rejected\n";
        }
    }
    std::cout << "Finished ring_pedersen_public_deserialize\n\n";
}

void test_ring_pedersen_zkp_verify(ring_pedersen_public_t* rp_pub, const std::vector<std::vector<uint8_t>>& mutations) {
    std::cout << "Target: ring_pedersen_parameters_zkp_verify\n";
    uint8_t aad[] = "aad";
    for (size_t i = 0; i < mutations.size(); i++) {
        const auto& m = mutations[i];
        int status = ring_pedersen_parameters_zkp_verify(rp_pub, aad, 3, m.data(), m.size());
        if (status == 0) { // ZKP_SUCCESS is 0
            std::cout << "  Size " << m.size() << " - Accepted\n";
        } else {
            std::cout << "  Size " << m.size() << " - Rejected\n";
        }
    }
    std::cout << "Finished ring_pedersen_parameters_zkp_verify\n\n";
}

void test_paillier_blum_zkp_verify(paillier_commitment_public_key_t* pc_pub, const std::vector<std::vector<uint8_t>>& mutations) {
    std::cout << "Target: paillier_commitment_paillier_blum_zkp_verify\n";
    uint8_t aad[] = "aad";
    for (size_t i = 0; i < mutations.size(); i++) {
        const auto& m = mutations[i];
        long status = paillier_commitment_paillier_blum_zkp_verify(pc_pub, aad, 3, m.data(), m.size());
        if (status == 0) { // ZKP_SUCCESS is 0
            std::cout << "  Size " << m.size() << " - Accepted\n";
        } else {
            std::cout << "  Size " << m.size() << " - Rejected\n";
        }
    }
    std::cout << "Finished paillier_commitment_paillier_blum_zkp_verify\n\n";
}

int main() {
    // 1. Paillier public key deserialize
    paillier_private_key_t* paillier_priv = NULL;
    paillier_public_key_t* paillier_pub = NULL;
    paillier_generate_key_pair(2048, &paillier_pub, &paillier_priv);
    uint32_t p_size = 0;
    paillier_public_key_serialize(paillier_pub, NULL, 0, &p_size);
    std::vector<uint8_t> valid_paillier(p_size);
    paillier_public_key_serialize(paillier_pub, valid_paillier.data(), p_size, &p_size);
    auto paillier_mutations = generate_mutations(valid_paillier);
    test_paillier_deserialize(paillier_mutations);

    // 2. Ring Pedersen public key deserialize
    ring_pedersen_private_t* rp_priv = NULL;
    ring_pedersen_public_t* rp_pub = NULL;
    ring_pedersen_generate_key_pair(2048, &rp_pub, &rp_priv);
    uint32_t rp_size = 0;
    ring_pedersen_public_serialize(rp_pub, NULL, 0, &rp_size);
    std::vector<uint8_t> valid_rp(rp_size);
    ring_pedersen_public_serialize(rp_pub, valid_rp.data(), rp_size, &rp_size);
    auto rp_mutations = generate_mutations(valid_rp);
    test_ring_pedersen_deserialize(rp_mutations);

    // 3. Ring Pedersen parameters ZKP verify
    uint32_t rp_zkp_size = 0;
    uint8_t aad[] = "aad";
    ring_pedersen_parameters_zkp_generate(rp_priv, aad, 3, NULL, 0, &rp_zkp_size);
    std::vector<uint8_t> valid_rp_zkp(rp_zkp_size);
    ring_pedersen_parameters_zkp_generate(rp_priv, aad, 3, valid_rp_zkp.data(), rp_zkp_size, &rp_zkp_size);
    auto rp_zkp_mutations = generate_mutations(valid_rp_zkp);
    test_ring_pedersen_zkp_verify(rp_pub, rp_zkp_mutations);

    // 4. Paillier Blum ZKP verify
    paillier_commitment_private_key_t* pc_priv = NULL;
    paillier_commitment_public_key_t* pc_pub = NULL;
    paillier_commitment_generate_private_key(2048, &pc_priv);
    pc_pub = (paillier_commitment_public_key_t*)paillier_commitment_private_cast_to_public(pc_priv);

    uint32_t pc_zkp_size = 0;
    paillier_commitment_paillier_blum_zkp_generate(pc_priv, aad, 3, NULL, 0, &pc_zkp_size);
    std::vector<uint8_t> valid_pc_zkp(pc_zkp_size);
    paillier_commitment_paillier_blum_zkp_generate(pc_priv, aad, 3, valid_pc_zkp.data(), pc_zkp_size, &pc_zkp_size);
    auto pc_zkp_mutations = generate_mutations(valid_pc_zkp);
    test_paillier_blum_zkp_verify(pc_pub, pc_zkp_mutations);

    // Free keys
    paillier_free_private_key(paillier_priv);
    paillier_free_public_key(paillier_pub);
    ring_pedersen_free_private(rp_priv);
    ring_pedersen_free_public(rp_pub);
    paillier_commitment_free_private_key(pc_priv);
    // pc_pub is just casted from priv, so it doesn't need to be freed separately or it double-frees.

    return 0;
}
