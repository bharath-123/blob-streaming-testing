package main

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"log"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/holiman/uint256"
)

const (
	RPC        = "http://localhost:8545"
	PrivateKey = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)

func main() {
	client, err := ethclient.Dial(RPC)
	if err != nil {
		log.Fatalf("Failed to connect to RPC: %v", err)
	}
	defer client.Close()

	privKey, err := crypto.HexToECDSA(PrivateKey)
	if err != nil {
		log.Fatalf("Failed to parse private key: %v", err)
	}

	pubKey := privKey.Public().(*ecdsa.PublicKey)
	sender := crypto.PubkeyToAddress(*pubKey)
	fmt.Printf("Sender address: %s\n", sender.Hex())

	chainID, err := client.ChainID(context.Background())
	if err != nil {
		log.Fatalf("Failed to get chain ID: %v", err)
	}
	fmt.Printf("Chain ID: %s\n", chainID.String())

	nonce, err := client.PendingNonceAt(context.Background(), sender)
	if err != nil {
		log.Fatalf("Failed to get nonce: %v", err)
	}
	fmt.Printf("Nonce: %d\n", nonce)

	head, err := client.HeaderByNumber(context.Background(), nil)
	if err != nil {
		log.Fatalf("Failed to get latest header: %v", err)
	}

	// Build two blobs filled with incrementing byte patterns.
	blob1 := makeBlob(0xaa)
	blob2 := makeBlob(0xbb)

	commitment1, err := kzg4844.BlobToCommitment(&blob1)
	if err != nil {
		log.Fatalf("Failed to compute commitment for blob1: %v", err)
	}
	commitment2, err := kzg4844.BlobToCommitment(&blob2)
	if err != nil {
		log.Fatalf("Failed to compute commitment for blob2: %v", err)
	}

	proof1, err := kzg4844.ComputeBlobProof(&blob1, commitment1)
	if err != nil {
		log.Fatalf("Failed to compute proof for blob1: %v", err)
	}
	proof2, err := kzg4844.ComputeBlobProof(&blob2, commitment2)
	if err != nil {
		log.Fatalf("Failed to compute proof for blob2: %v", err)
	}

	// EIP-4844 requires a non-zero blobFeeCap.
	var blobFeeCap *uint256.Int
	if head.ExcessBlobGas != nil {
		blobBaseFee := eip4844BlobBaseFee(*head.ExcessBlobGas)
		// Add a 2x buffer so the tx is accepted.
		blobFeeCap = uint256.NewInt(0).Mul(blobBaseFee, uint256.NewInt(2))
	} else {
		blobFeeCap = uint256.NewInt(1e9) // 1 gwei fallback
	}

	gasTipCap := big.NewInt(1e9)  // 1 gwei
	gasFeeCap := big.NewInt(50e9) // 50 gwei

	sidecar := &types.BlobTxSidecar{
		Blobs:       []kzg4844.Blob{blob1, blob2},
		Commitments: []kzg4844.Commitment{commitment1, commitment2},
		Proofs:      []kzg4844.Proof{proof1, proof2},
	}

	blobTx := &types.BlobTx{
		ChainID:    uint256.MustFromBig(chainID),
		Nonce:      nonce,
		GasTipCap:  uint256.MustFromBig(gasTipCap),
		GasFeeCap:  uint256.MustFromBig(gasFeeCap),
		Gas:        21000,
		To:         common.HexToAddress("0x000000000000000000000000000000000000dead"),
		Value:      uint256.NewInt(0),
		BlobFeeCap: blobFeeCap,
		BlobHashes: sidecar.BlobHashes(),
		Sidecar:    sidecar,
	}

	signer := types.NewCancunSigner(chainID)
	tx, err := types.SignNewTx(privKey, signer, blobTx)
	if err != nil {
		log.Fatalf("Failed to sign transaction: %v", err)
	}

	fmt.Printf("Sending blob tx with 2 blobs, tx hash: %s\n", tx.Hash().Hex())

	err = client.SendTransaction(context.Background(), tx)
	if err != nil {
		log.Fatalf("Failed to send transaction: %v", err)
	}

	fmt.Printf("Transaction submitted successfully: %s\n", tx.Hash().Hex())
}

// makeBlob returns a blob where every field element starts with the given fill byte.
func makeBlob(fill byte) kzg4844.Blob {
	var blob kzg4844.Blob
	for i := 0; i < len(blob); i += 32 {
		// First byte of each 32-byte field element must be < 0x73 (BLS field modulus constraint).
		blob[i] = fill % 0x73
		for j := 1; j < 32 && i+j < len(blob); j++ {
			blob[i+j] = fill
		}
	}
	return blob
}

// eip4844BlobBaseFee computes the blob base fee from excess blob gas (EIP-4844 §4.2).
func eip4844BlobBaseFee(excessBlobGas uint64) *uint256.Int {
	// MIN_BASE_FEE_PER_BLOB_GAS = 1, BLOB_BASE_FEE_UPDATE_FRACTION = 3338477
	const fraction = 3338477
	result := uint256.NewInt(1)
	if excessBlobGas == 0 {
		return result
	}
	// fake_exponential approximation: base * e^(excess / fraction)
	// Simple integer approximation: 1 * (excess / fraction + 1) — good enough for fee cap.
	approx := excessBlobGas/fraction + 1
	return uint256.NewInt(approx)
}
