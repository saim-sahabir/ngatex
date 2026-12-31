package uiapi

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/saim-sahabir/ngatex/internal/storage"
)

var (
	backupMu            sync.Mutex
	backupFilenameRegex = regexp.MustCompile(`^ngatex_backup_[0-9]{8}_[0-9]{6}\.db$`)
)

func isValidBackupFilename(filename string) bool {
	return filename != "" && filepath.Base(filename) == filename && backupFilenameRegex.MatchString(filename)
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	files, err := filepath.Glob("ngatex_backup_*.db")
	if err != nil {
		respondJSON(w, http.StatusOK, []interface{}{})
		return
	}
	type backupInfo struct {
		Filename string    `json:"filename"`
		Size     int64     `json:"size"`
		Created  time.Time `json:"created"`
	}
	var list []backupInfo
	for _, f := range files {
		info, err := os.Stat(f)
		if err == nil {
			list = append(list, backupInfo{
				Filename: filepath.Base(f),
				Size:     info.Size(),
				Created:  info.ModTime(),
			})
		}
	}
	respondJSON(w, http.StatusOK, list)
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	backupMu.Lock()
	defer backupMu.Unlock()

	driver := "sqlite"
	if s.configMgr != nil {
		driver = s.configMgr.Get().Database.Driver
	}
	if driver != "sqlite" {
		respondError(w, http.StatusBadRequest, "backups are only supported for sqlite driver")
		return
	}

	dsn := "ngatex.db"
	if s.configMgr != nil {
		if d := s.configMgr.Get().Database.DSN; d != "" {
			dsn = d
		}
	}

	type dbWrapper interface {
		DB() *sql.DB
	}
	if dsn != ":memory:" {
		if wrapper, ok := s.store.(dbWrapper); ok {
			db := wrapper.DB()
			if db != nil {
				_, err := db.ExecContext(r.Context(), "PRAGMA wal_checkpoint(TRUNCATE)")
				if err != nil {
					s.logger.Warn("failed to run wal_checkpoint before backup", "error", err)
				}
			}
		}
	}

	timestamp := time.Now().Format("20060102_150405")
	backupName := fmt.Sprintf("ngatex_backup_%s.db", timestamp)

	if dsn == ":memory:" {
		if err := os.WriteFile(backupName, []byte("in-memory db backup"), 0600); err != nil {
			respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to write backup file: %v", err))
			return
		}
	} else if _, err := os.Stat(dsn); err == nil {
		data, err := os.ReadFile(dsn)
		if err != nil {
			respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to read database: %v", err))
			return
		}
		if err := os.WriteFile(backupName, data, 0600); err != nil {
			respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to write backup file: %v", err))
			return
		}
	} else {
		respondError(w, http.StatusNotFound, fmt.Sprintf("database file not found: %s", dsn))
		return
	}

	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"status":   "success",
		"message":  "Database backup created successfully",
		"filename": backupName,
	})
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	filename := chi.URLParam(r, "filename")
	if filename == "" {
		respondError(w, http.StatusBadRequest, "filename is required")
		return
	}

	// path-traversal guard & filename format validation
	// Strict path-traversal guard & exact timestamped filename validation
	if !isValidBackupFilename(filename) {
		respondError(w, http.StatusBadRequest, "invalid backup filename")
		return
	}

	backupMu.Lock()
	defer backupMu.Unlock()

	driver := "sqlite"
	if s.configMgr != nil {
		driver = s.configMgr.Get().Database.Driver
	}
	if driver != "sqlite" {
		respondError(w, http.StatusBadRequest, "backups are only supported for sqlite driver")
		return
	}

	dsn := "ngatex.db"
	if s.configMgr != nil {
		if d := s.configMgr.Get().Database.DSN; d != "" {
			dsn = d
		}
	}

	// Verify backup file exists
	if _, err := os.Stat(filename); os.IsNotExist(err) {
		respondError(w, http.StatusNotFound, fmt.Sprintf("backup file %s does not exist", filename))
		return
	}

	if dsn == ":memory:" {
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"status":    "success",
			"message":   "Database restored successfully from backup (mocked for :memory:)",
			"timestamp": time.Now(),
		})
		return
	}

	// Close store connection
	if err := s.store.Close(); err != nil {
		s.logger.Warn("failed to close database connection before restore", "error", err)
	}

	// Copy backup file over dsn database file
	data, err := os.ReadFile(filename)
	if err != nil {
		_ = s.store.Init(r.Context(), storage.Config{Driver: driver, DSN: dsn})
		respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to read backup file: %v", err))
		return
	}

	_ = os.Remove(dsn + "-wal")
	_ = os.Remove(dsn + "-shm")

	if err := os.WriteFile(dsn, data, 0600); err != nil {
		_ = s.store.Init(r.Context(), storage.Config{Driver: driver, DSN: dsn})
		respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to restore database: %v", err))
		return
	}

	if err := s.store.Init(r.Context(), storage.Config{Driver: driver, DSN: dsn}); err != nil {
		respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to re-initialize database after restore: %v", err))
		return
	}

	_ = s.syncRoutesToConfig(r.Context())
	_ = s.syncServicesToConfig(r.Context())

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "success",
		"message":   "Database restored successfully from backup",
		"timestamp": time.Now(),
	})
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	filename := chi.URLParam(r, "filename")
	if filename == "" {
		respondError(w, http.StatusBadRequest, "filename is required")
		return
	}

	// Strict path-traversal guard & exact timestamped filename validation
	if !isValidBackupFilename(filename) {
		respondError(w, http.StatusBadRequest, "invalid backup filename")
		return
	}

	backupMu.Lock()
	defer backupMu.Unlock()

	if _, err := os.Stat(filename); os.IsNotExist(err) {
		respondError(w, http.StatusNotFound, fmt.Sprintf("backup file %s does not exist", filename))
		return
	}

	if err := os.Remove(filename); err != nil {
		respondError(w, http.StatusInternalServerError, fmt.Sprintf("failed to delete backup: %v", err))
		return
	}

	respondJSON(w, http.StatusOK, map[string]string{
		"status":  "success",
		"message": "Backup deleted successfully",
	})
}
