# quantum_safe/pqc_lab.py
from oqs import KeyEncapsulation, Signature
import hashlib
import time

class QuantumSafeAgent:
    """Agent with post-quantum cryptography capabilities"""

    def __init__(self):
        # Initialize quantum-safe algorithms
        self.kem = KeyEncapsulation("Kyber1024")
        self.sig = Signature("Dilithium5")

        # Generate keypairs
        self.kem_public_key = self.kem.generate_keypair()
        self.sig_public_key = self.sig.generate_keypair()

    def secure_communication(self, message: bytes) -> dict:
        """Establish quantum-safe encrypted channel"""
        # Encapsulate shared secret
        ciphertext, shared_secret = self.kem.encap_secret(self.kem_public_key)

        # Use shared secret for AES encryption
        encrypted_message = self._aes_encrypt(message, shared_secret)

        # Sign the message
        signature = self.sig.sign(message)

        return {
            'ciphertext': ciphertext,
            'encrypted_message': encrypted_message,
            'signature': signature,
            'algorithm': 'Kyber1024+Dilithium5',
            'quantum_safe': True
        }

    def benchmark_pqc(self):
        """Benchmark post-quantum algorithms"""
        algorithms = ['Kyber512', 'Kyber768', 'Kyber1024']
        results = {}

        for alg in algorithms:
            kem = KeyEncapsulation(alg)

            # Key generation benchmark
            start = time.perf_counter()
            public_key = kem.generate_keypair()
            keygen_time = time.perf_counter() - start

            # Encapsulation benchmark
            start = time.perf_counter()
            ciphertext, shared_secret = kem.encap_secret(public_key)
            encap_time = time.perf_counter() - start

            results[alg] = {
                'keygen_ms': keygen_time * 1000,
                'encap_ms': encap_time * 1000,
                'public_key_size': len(public_key),
                'ciphertext_size': len(ciphertext)
            }

        return results
