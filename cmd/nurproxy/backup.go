package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/dataperms"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
)

// backupFiles are the data-dir entries a backup captures. nurproxy.db is written
// as a consistent VACUUM INTO snapshot; the key files are copied verbatim. The
// keys are REQUIRED for a restore to be useful: every provider config and TLS
// private key in the DB is encrypted with encryption.key, and acme-account.key
// identifies the ACME account so issued certs can keep renewing. A DB without
// its keys restores to an install that cannot decrypt its own secrets.
// recovery-authority.key signs what the root helpers on the agents carry out:
// each helper pins its public key at bootstrap and refuses any other.
const (
	dbFileName            = "nurproxy.db"
	encryptionKeyName     = "encryption.key"
	acmeAccountKeyName    = "acme-account.key"
	recoveryAuthorityName = "recovery-authority.key"
)

// backupKeyNames are the key files next to the database in an archive.
var backupKeyNames = []string{encryptionKeyName, acmeAccountKeyName, recoveryAuthorityName}

// resolveDataDir returns the data dir from the flag, falling back to NP_DATA_DIR
// then the ./data default — matching the server's own resolution order.
func resolveDataDir(flagVal string) string {
	if flagVal != "" {
		return flagVal
	}
	if env := os.Getenv("NP_DATA_DIR"); env != "" {
		return env
	}
	return "./data"
}

// cmdBackup writes a gzipped tar of the orchestrator's data dir (a consistent DB
// snapshot plus the keys in backupKeyNames) to an output file. It is
// safe to run while the orchestrator is live.
//
//	nurproxy backup [--data-dir DIR] [-o OUTFILE]
func cmdBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "Data directory (default: $NP_DATA_DIR or ./data)")
	out := fs.String("o", "", "Output file (default: nurproxy-backup-<timestamp>.tar.gz)")
	if _, err := parseArgs(fs, args, ""); err != nil {
		fatalf("backup: %v", err)
	}

	dir := resolveDataDir(*dataDir)
	outPath := *out
	if outPath == "" {
		outPath = fmt.Sprintf("nurproxy-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	}

	if err := backupDataDir(dir, outPath); err != nil {
		fatalf("backup: %v", err)
	}
	fmt.Printf("Backup written to %s\n", outPath)
	fmt.Fprintf(os.Stderr, "backup: WARNING: %s contains the plaintext %s and %s — store it as a secret (anyone with it can decrypt every provider config and TLS key in the DB, and sign changes the agents' root helpers accept)\n", outPath, encryptionKeyName, recoveryAuthorityName)
}

// backupDataDir writes a gzipped tar of a consistent DB snapshot plus the key
// files from dataDir to outPath. Missing key files are skipped with a warning.
func backupDataDir(dataDir, outPath string) error {
	source, err := dataperms.OpenDir(dataDir, false)
	if err != nil {
		return err
	}
	defer source.Close()
	if _, err := source.Harden(); err != nil {
		return err
	}
	dbFile, err := source.OpenRegular(dbFileName)
	if err != nil {
		return fmt.Errorf("no safe database at %s (is the data dir correct?): %w", filepath.Join(dataDir, dbFileName), err)
	}
	defer dbFile.Close()
	keys := map[string]*os.File{}
	defer func() {
		for _, f := range keys {
			_ = f.Close()
		}
	}()
	for _, name := range backupKeyNames {
		f, openErr := source.OpenRegular(name)
		if errors.Is(openErr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "backup: warning: %s not found, omitting from archive\n", name)
			continue
		}
		if openErr != nil {
			return fmt.Errorf("opening safe %s: %w", name, openErr)
		}
		keys[name] = f
	}

	// Snapshot the DB to a temp file so we archive a consistent image even while
	// the orchestrator is writing. VACUUM INTO refuses to overwrite, so use a
	// fresh temp path and remove it afterward.
	snapDir, err := os.MkdirTemp("", "nurproxy-backup-")
	if err != nil {
		return fmt.Errorf("creating temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(snapDir) }()
	snapPath := filepath.Join(snapDir, dbFileName)
	boundDBPath, err := dataperms.BoundFilePath(dbFile)
	if err != nil {
		return fmt.Errorf("binding database snapshot source: %w", err)
	}
	if err := db.SnapshotTo(boundDBPath, snapPath); err != nil {
		return err
	}
	if same, err := source.SameFile(dbFileName, dbFile); err != nil || !same {
		return fmt.Errorf("database changed while snapshotting")
	}
	for name, held := range keys {
		if same, err := source.SameFile(name, held); err != nil || !same {
			return fmt.Errorf("%s changed while backing up", name)
		}
	}

	outDir, err := dataperms.OpenDir(filepath.Dir(outPath), false)
	if err != nil {
		return fmt.Errorf("opening backup output directory: %w", err)
	}
	defer outDir.Close()
	outName := filepath.Base(outPath)
	if outName == "." || outName == string(filepath.Separator) {
		return fmt.Errorf("invalid backup output path")
	}
	if err := outDir.ValidateReplace(outName); err != nil {
		return err
	}
	f, tempName, err := outDir.CreateTemp("backup")
	if err != nil {
		return fmt.Errorf("creating staged backup: %w", err)
	}
	committed := false
	defer func() {
		_ = f.Close()
		if !committed {
			_ = outDir.Remove(tempName)
		}
	}()

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	if err := addFileToTar(tw, snapPath, dbFileName); err != nil {
		return fmt.Errorf("archiving database: %w", err)
	}
	for _, name := range backupKeyNames {
		in, ok := keys[name]
		if !ok {
			continue
		}
		if err := addOpenFileToTar(tw, in, name); err != nil {
			return fmt.Errorf("archiving %s: %w", name, err)
		}
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("finalizing archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("finalizing gzip: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("syncing backup: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing backup: %w", err)
	}
	if err := outDir.Rename(tempName, outName); err != nil {
		return fmt.Errorf("installing backup: %w", err)
	}
	committed = true
	return nil
}

// cmdRestore extracts a backup archive into a data dir. It refuses to clobber an
// existing database unless --force is given.
//
//	nurproxy restore [--data-dir DIR] [--force] ARCHIVE
func cmdRestore(args []string) {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "Data directory to restore into (default: $NP_DATA_DIR or ./data)")
	force := fs.Bool("force", false, "Overwrite an existing database in the data dir")
	archive, err := parseArgs(fs, args, "archive argument")
	if err != nil {
		fatalf("restore: %v (e.g. `nurproxy restore backup.tar.gz`)", err)
	}
	dir := resolveDataDir(*dataDir)

	// A live orchestrator holds the DB open in WAL mode; replacing the file
	// underneath it corrupts the restored state. Warn whenever --force is about
	// to overwrite an existing database.
	if *force {
		if _, err := os.Stat(filepath.Join(dir, dbFileName)); err == nil {
			fmt.Fprintln(os.Stderr, "restore: WARNING: overwriting the existing database — if the orchestrator is running, stop it before restoring")
		}
	}

	restored, err := restoreArchive(archive, dir, *force)
	if err != nil {
		fatalf("restore: %v", err)
	}
	fmt.Printf("Restored %d file(s) into %s\n", restored, dir)
	fmt.Println("Start the orchestrator against this data dir to bring it back up.")
}

// restoreArchive extracts the recognized NurProxy files from a backup archive
// into dataDir, returning the number of files restored. It refuses to clobber an
// existing database unless force is set, and ignores any entry that isn't one of
// the known flat filenames (rejecting path traversal and stray content).
//
// The restore is ATOMIC with respect to the existing data dir: every entry is
// first extracted to a temp file alongside its destination, the whole archive is
// read to completion (so gzip's CRC validates the full stream and a truncated or
// corrupt archive is caught) and only then are the temp files renamed into place.
// On any error before the commit, the temp files are removed and the existing
// data dir is left byte-for-byte untouched.
func restoreArchive(archivePath, dataDir string, force bool) (int, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, fmt.Errorf("opening %s: %w", archivePath, err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("%s is not a gzip archive: %w", archivePath, err)
	}
	defer gz.Close()

	dir, err := dataperms.OpenDir(dataDir, true)
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	if _, err := dir.Harden(); err != nil {
		return 0, err
	}
	if exists, err := dir.Exists(dbFileName); err != nil {
		return 0, err
	} else if exists && !force {
		return 0, fmt.Errorf("%s already has a %s — refusing to overwrite (pass --force to replace it)", dataDir, dbFileName)
	}

	allowed := map[string]bool{dbFileName: true}
	for _, name := range backupKeyNames {
		allowed[name] = true
	}

	// staged maps the final filename to the temp file it has been extracted to.
	// Until the whole archive verifies we touch nothing in dataDir but these
	// temps, which are removed on any failure path.
	staged := map[string]string{}
	committed := false
	defer func() {
		if !committed {
			for _, tmp := range staged {
				_ = dir.Remove(tmp)
			}
		}
	}()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			// A truncated/corrupt archive surfaces here (incl. gzip CRC). The
			// defer wipes the staged temps; dataDir is untouched.
			return 0, fmt.Errorf("reading archive: %w", err)
		}
		// Only known, flat filenames are honored — this rejects path traversal
		// (../, absolute paths) and any unexpected entries outright.
		name := filepath.Base(hdr.Name)
		if hdr.Typeflag != tar.TypeReg || name != hdr.Name || !allowed[name] {
			fmt.Fprintf(os.Stderr, "restore: skipping unexpected entry %q\n", hdr.Name)
			continue
		}
		if _, duplicate := staged[name]; duplicate {
			return 0, fmt.Errorf("archive contains duplicate %s", name)
		}
		tmp, err := extractToTemp(dir, name, tr)
		if err != nil {
			return 0, fmt.Errorf("staging %s: %w", name, err)
		}
		staged[name] = tmp
	}

	if len(staged) == 0 {
		return 0, fmt.Errorf("archive contained no recognizable NurProxy files")
	}

	// The archive read cleanly. Before installing the new DB, guard against a key
	// mismatch: if the archive omits encryption.key but the target already has one,
	// the restored DB would be decrypted with a stale key. Refuse rather than
	// silently leave a DB that cannot read its own secrets.
	if _, bringsKey := staged[encryptionKeyName]; !bringsKey {
		if _, bringsDB := staged[dbFileName]; bringsDB {
			exists, err := dir.Exists(encryptionKeyName)
			if err != nil {
				return 0, err
			}
			if exists {
				return 0, fmt.Errorf("archive has no %s but %s already exists — the existing key may not match the restored %s; restore from a backup that includes the key, or remove the stale key deliberately first", encryptionKeyName, filepath.Join(dataDir, encryptionKeyName), dbFileName)
			}
		}
	}

	_, bringsDB := staged[dbFileName]
	_, bringsAuthority := staged[recoveryAuthorityName]

	// Commit: rename each staged temp over its destination. The DB is installed
	// first; once it lands we clear any stale -wal/-shm so SQLite can't replay a
	// journal that belonged to the previous database.
	restored := 0
	commit := func(name string) error {
		if err := dir.Rename(staged[name], name); err != nil {
			return fmt.Errorf("installing %s: %w", name, err)
		}
		delete(staged, name)
		restored++
		return nil
	}
	if _, ok := staged[dbFileName]; ok {
		if err := commit(dbFileName); err != nil {
			return restored, err
		}
		for _, sidecar := range []string{dbFileName + "-wal", dbFileName + "-shm"} {
			if err := dir.Remove(sidecar); err != nil {
				return restored, fmt.Errorf("removing stale %s: %w", sidecar, err)
			}
		}
	}
	for name := range staged {
		if err := commit(name); err != nil {
			return restored, err
		}
	}

	committed = true
	if _, err := dir.Harden(); err != nil {
		return restored, fmt.Errorf("restricting restored files: %w", err)
	}
	if bringsDB && !bringsAuthority {
		if warning := missingAuthorityWarning(dir); warning != "" {
			fmt.Fprintln(os.Stderr, "restore: WARNING: "+warning)
		}
	}
	return restored, nil
}

// missingAuthorityWarning says what an archive without recovery-authority.key
// means for the agents in the database just restored into dir. It is empty
// when none of them uses a root helper.
func missingAuthorityWarning(dir *dataperms.Dir) string {
	helpers, err := restoredRecoveryHelpers(dir)
	if err == nil && helpers == 0 {
		return ""
	}
	affected := fmt.Sprintf("%d agent(s) in it use a root helper, which accepts", helpers)
	if err != nil {
		affected = fmt.Sprintf("whether agents in it use a root helper could not be checked (%v); such a helper accepts", err)
	}
	warning := fmt.Sprintf("the archive has no %s (backups made before 0.8.0 lack it). %s only changes signed with the key it was set up with. ", recoveryAuthorityName, affected)
	if exists, err := dir.Exists(recoveryAuthorityName); err == nil && exists {
		return warning + "The key already in this data directory was kept; it fits only if it comes from the installation the backup was made from. If it does not, " + authorityRepairHint
	}
	return warning + "Before you start the orchestrator, " + authorityRepairHint
}

// authorityRepairHint finishes a sentence about a root helper authority that
// does not match the agents.
const authorityRepairHint = "copy " + recoveryAuthorityName + " from the old data directory into this one. If it is lost, every root helper has to be pointed at the new key by hand: see \"Backup without the recovery key\" on the Backup & restore wiki page."

func restoredRecoveryHelpers(dir *dataperms.Dir) (int, error) {
	file, err := dir.OpenRegular(dbFileName)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	path, err := dataperms.BoundFilePath(file)
	if err != nil {
		return 0, err
	}
	return db.CountRecoveryHelpersInFile(path)
}

// newAuthorityWarning is logged when the orchestrator had to create
// recovery-authority.key although agents already trust another one.
func newAuthorityWarning(created bool, countHelpers func() (int, error)) string {
	if !created {
		return ""
	}
	helpers, err := countHelpers()
	if err != nil {
		return fmt.Sprintf("created a new %s, but could not check whether agents trust an older one: %v", recoveryAuthorityName, err)
	}
	if helpers == 0 {
		return ""
	}
	return fmt.Sprintf("%s was missing and a new one was created, but %d agent(s) use a root helper that trusts the old key and will refuse every change. Stop the orchestrator and %s", recoveryAuthorityName, helpers, authorityRepairHint)
}

// extractToTemp writes the current tar entry to a temp file in dataDir (same
// filesystem as the destination, so the later rename is atomic) and returns its
// path. The temp is named after the target so a crash leaves it obviously stray.
func extractToTemp(dir *dataperms.Dir, name string, tr io.Reader) (string, error) {
	tmp, tempName, err := dir.CreateTemp("restore-" + name)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(tmp, tr); err != nil {
		_ = tmp.Close()
		_ = dir.Remove(tempName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = dir.Remove(tempName)
		return "", err
	}
	return tempName, nil
}

// addFileToTar writes the file at srcPath into the tar under name with mode 0600.
func addFileToTar(tw *tar.Writer, srcPath, name string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	return addOpenFileToTar(tw, in, name)
}

func addOpenFileToTar(tw *tar.Writer, in *os.File, name string) error {
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:    name,
		Mode:    0600,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}); err != nil {
		return err
	}
	_, err = io.Copy(tw, in)
	return err
}

// cmdDB handles the `nurproxy db` subcommands. `db version` prints the applied
// schema version of the local database against this binary's target — the
// visibility half of #75 (down-migrations stay out of scope; backup/restore is
// the rollback story). Read-only: never migrates, never needs the encryption
// key, safe against a live orchestrator. `db vacuum` rebuilds the file to give
// free pages back to the file system.
//
//	nurproxy db version [--data-dir DIR]
//	nurproxy db vacuum [--data-dir DIR]
func cmdDB(args []string) {
	if len(args) < 1 || (args[0] != "version" && args[0] != "vacuum") {
		fmt.Println("Usage: nurproxy db version|vacuum [--data-dir DIR]")
		os.Exit(2)
	}
	if args[0] == "vacuum" {
		cmdDBVacuum(args[1:])
		return
	}
	fs := flag.NewFlagSet("db version", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "Data directory (default: $NP_DATA_DIR or ./data)")
	if _, err := parseArgs(fs, args[1:], ""); err != nil {
		fatalf("db version: %v", err)
	}

	path := filepath.Join(resolveDataDir(*dataDir), dbFileName)
	if _, err := os.Stat(path); err != nil {
		fatalf("db version: %v", err)
	}
	current, target, err := db.SchemaVersion(path)
	if err != nil {
		fatalf("db version: %v", err)
	}
	fmt.Printf("schema version: %d (binary target: %d)\n", current, target)
	switch {
	case current == target:
		fmt.Println("up to date")
	case current < target:
		fmt.Printf("%d migration(s) pending — applied on the next orchestrator start\n", target-current)
	default:
		fmt.Printf("database is AHEAD of this binary by %d version(s) — it was migrated by a newer nurproxy; run that version\n", current-target)
	}
}

// cmdDBVacuum rebuilds the database file so the space of deleted rows goes back
// to the file system. The orchestrator does this by itself at start when more
// than half of the file is free; this is the manual way. It needs free disk
// space of about the database size while it runs.
//
//	nurproxy db vacuum [--data-dir DIR]
func cmdDBVacuum(args []string) {
	fs := flag.NewFlagSet("db vacuum", flag.ExitOnError)
	dataDir := fs.String("data-dir", "", "Data directory (default: $NP_DATA_DIR or ./data)")
	if _, err := parseArgs(fs, args, ""); err != nil {
		fatalf("db vacuum: %v", err)
	}
	res, err := vacuumDataDir(resolveDataDir(*dataDir))
	if err != nil {
		fatalf("db vacuum: %v", err)
	}
	fmt.Printf("database vacuumed: %.1f MB -> %.1f MB in %s\n",
		float64(res.BeforeBytes)/(1<<20), float64(res.AfterBytes)/(1<<20), res.Took.Round(time.Millisecond))
}

func vacuumDataDir(dataDir string) (db.VacuumResult, error) {
	dir, err := dataperms.OpenDir(dataDir, false)
	if err != nil {
		return db.VacuumResult{}, err
	}
	defer dir.Close()
	dbFile, err := dir.OpenRegular(dbFileName)
	if err != nil {
		return db.VacuumResult{}, fmt.Errorf("no safe database at %s (is the data dir correct?): %w", filepath.Join(dataDir, dbFileName), err)
	}
	defer dbFile.Close()
	path, err := dataperms.BoundFilePath(dbFile)
	if err != nil {
		return db.VacuumResult{}, fmt.Errorf("binding database: %w", err)
	}
	return db.VacuumFile(path)
}
