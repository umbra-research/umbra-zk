// Command prover is the Umbra-ZK v0.1.0 proving service.
//
// It supports two modes:
//
//	prover --setup   Run Groth16 trusted setup and persist keys.
//	prover --serve   Start the gRPC ProverService with graceful shutdown.
//
// All logging uses structured slog output. Graceful shutdown is triggered
// by SIGINT or SIGTERM signals.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc"

	proverPkg "github.com/umbra-research/umbra-zk/internal/prover"
)

const version = "0.1.0"

func main() {
	// ── Flags ──────────────────────────────────
	setup := flag.Bool("setup", false, "Run Groth16 trusted setup and save keys")
	serve := flag.Bool("serve", false, "Start the gRPC ProverService")
	port := flag.String("port", ":50051", "gRPC listen address")
	workers := flag.Int("workers", 4, "Number of parallel MSM workers")
	pkPath := flag.String("pk", "delegation.pk", "Path to proving key file")
	vkPath := flag.String("vk", "delegation.vk", "Path to verification key file")
	flag.Parse()

	// ── Logger ─────────────────────────────────
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	logger.Info("umbra-zk prover starting",
		"version", version,
		"workers", *workers,
	)

	switch {
	case *setup:
		runSetup(logger, *workers, *pkPath, *vkPath)
	case *serve:
		runServe(logger, *workers, *port, *pkPath, *vkPath)
	default:
		fmt.Printf("umbra-zk prover v%s\n\n", version)
		fmt.Println("Usage:")
		fmt.Println("  prover --setup    Run Groth16 trusted setup")
		fmt.Println("  prover --serve    Start gRPC ProverService")
		fmt.Println()
		flag.PrintDefaults()
	}
}

func runSetup(logger *slog.Logger, workers int, pkPath, vkPath string) {
	engine := proverPkg.New(
		proverPkg.WithNumWorkers(workers),
		proverPkg.WithLogger(logger),
		proverPkg.WithKeyPaths(pkPath, vkPath),
	)

	if err := engine.EnsureReady(); err != nil {
		logger.Error("engine initialization failed", "error", err)
		os.Exit(1)
	}

	logger.Info("trusted setup complete",
		"constraints", engine.GetConstraintCount(),
		"pk_path", pkPath,
		"vk_path", vkPath,
	)
}

func runServe(logger *slog.Logger, workers int, port, pkPath, vkPath string) {
	// ── Engine ─────────────────────────────────
	engine := proverPkg.New(
		proverPkg.WithNumWorkers(workers),
		proverPkg.WithLogger(logger),
		proverPkg.WithKeyPaths(pkPath, vkPath),
	)

	// Pre-warm: compile circuit and load/generate keys.
	logger.Info("pre-warming prover engine")
	if err := engine.EnsureReady(); err != nil {
		logger.Error("engine pre-warm failed", "error", err)
		os.Exit(1)
	}
	logger.Info("engine ready",
		"constraints", engine.GetConstraintCount(),
	)

	// ── Server ─────────────────────────────────
	_ = proverPkg.NewServer(engine, proverPkg.WithServerLogger(logger))

	// ── gRPC Listener ──────────────────────────
	lis, err := net.Listen("tcp", port)
	if err != nil {
		logger.Error("failed to listen", "port", port, "error", err)
		os.Exit(1)
	}

	grpcServer := grpc.NewServer()
	// TODO: Register ProverService when proto-generated stubs are available.
	// umbraV1.RegisterProverServiceServer(grpcServer, proverServer)

	// ── Graceful Shutdown ──────────────────────
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("gRPC server listening",
			"address", port,
			"version", version,
		)
		if err := grpcServer.Serve(lis); err != nil {
			logger.Error("gRPC server error", "error", err)
		}
	}()

	// Block until shutdown signal.
	<-ctx.Done()
	logger.Info("shutdown signal received, draining connections...")

	grpcServer.GracefulStop()
	logger.Info("server stopped gracefully")
}
