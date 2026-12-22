// SPDX-License-Identifier: MIT
package acvd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
)

const (
	acvdShopCatalogVersion  = 1
	maxACVDShopCatalogBytes = 8 << 20
	maxACVDShopParts        = 4096
	maxACVDShopKeyItems     = 8192
	maxACVDShopPageLimit    = 1024
	acvdShopIDNormal        = uint32(1)
)

// ShopCatalog is an operator-supplied, clean-room JSON catalog loaded from
// <data-dir>/world-acvd/shop_catalog.json (or Config.ShopCatalogPath).
// Operators generate it locally from their own legal BLUS31194 game files
// using scripts/extract_acvd_shop_catalog.py. No copyrighted game data is
// shipped in OveredLink.
type ShopCatalog struct {
	Version  int                `json:"version"`
	Parts    []ShopPartEntry    `json:"parts"`
	KeyItems []ShopKeyItemEntry `json:"key_items,omitempty"`

	partsByCat    map[uint32][]*ShopPartEntry
	partByLineup  map[shopPartKey]*ShopPartEntry
	partByCatID   map[partCatID]*ShopPartEntry
	keyItemsByCat map[uint32][]*ShopKeyItemEntry
	keyItemByKey  map[shopKeyItemKey]*ShopKeyItemEntry
}

// ShopPartEntry defines one buyable part in the ACVD Parts Shop (0x03DF / 0x03DD).
type ShopPartEntry struct {
	ShopID      uint32 `json:"shop_id,omitempty"`
	LineupID    uint32 `json:"lineup_id"`
	Category    uint32 `json:"category"`
	PartsID     uint32 `json:"parts_id"`
	Price       uint32 `json:"price"`
	UnlockLevel uint32 `json:"unlock_level,omitempty"`
}

// ShopKeyItemEntry defines one buyable Emblem/Decal (0x20000|cat) or Workshop
// Theme/Prop (0x30000|cat) entry in 0x03D8 / 0x03D7.
type ShopKeyItemEntry struct {
	ShopKey1   uint32 `json:"shop_key1"`
	CategoryID uint32 `json:"category_id"`
	ShopKey2   uint32 `json:"shop_key2"`
	ParamRowID uint32 `json:"param_row_id"`
	Price      uint32 `json:"price"`
}

type shopPartKey struct {
	shopID   uint32
	lineupID uint32
}

type partCatID struct {
	cat     uint32
	partsID uint32
}

type shopKeyItemKey struct {
	key1 uint32
	key2 uint32
}

// LoadShopCatalog parses and indexes an ACVD shop_catalog.json file.
func LoadShopCatalog(path string) (*ShopCatalog, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxACVDShopCatalogBytes {
		return nil, fmt.Errorf("acvd shop catalog %q exceeds %d bytes", path, maxACVDShopCatalogBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cat ShopCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse acvd shop catalog %q: %w", path, err)
	}
	if cat.Version != acvdShopCatalogVersion {
		return nil, fmt.Errorf("unsupported acvd shop catalog version %d", cat.Version)
	}
	if len(cat.Parts) > maxACVDShopParts {
		return nil, errors.New("acvd shop catalog parts limit exceeded")
	}
	if len(cat.KeyItems) > maxACVDShopKeyItems {
		return nil, errors.New("acvd shop catalog key_items limit exceeded")
	}

	cat.partsByCat = make(map[uint32][]*ShopPartEntry)
	cat.partByLineup = make(map[shopPartKey]*ShopPartEntry, len(cat.Parts))
	cat.partByCatID = make(map[partCatID]*ShopPartEntry, len(cat.Parts))
	for i := range cat.Parts {
		e := &cat.Parts[i]
		if e.ShopID == 0 {
			e.ShopID = acvdShopIDNormal
		}
		if e.LineupID == 0 || e.PartsID == 0 {
			continue
		}
		cat.partsByCat[e.Category] = append(cat.partsByCat[e.Category], e)
		cat.partByLineup[shopPartKey{shopID: e.ShopID, lineupID: e.LineupID}] = e
		if _, exists := cat.partByCatID[partCatID{cat: e.Category, partsID: e.PartsID}]; !exists {
			cat.partByCatID[partCatID{cat: e.Category, partsID: e.PartsID}] = e
		}
	}
	for k := range cat.partsByCat {
		sort.Slice(cat.partsByCat[k], func(i, j int) bool {
			return cat.partsByCat[k][i].LineupID < cat.partsByCat[k][j].LineupID
		})
	}

	cat.keyItemsByCat = make(map[uint32][]*ShopKeyItemEntry)
	cat.keyItemByKey = make(map[shopKeyItemKey]*ShopKeyItemEntry, len(cat.KeyItems))
	for i := range cat.KeyItems {
		e := &cat.KeyItems[i]
		if e.ShopKey1 == 0 || e.ShopKey2 == 0 {
			continue
		}
		cat.keyItemsByCat[e.CategoryID] = append(cat.keyItemsByCat[e.CategoryID], e)
		cat.keyItemByKey[shopKeyItemKey{key1: e.ShopKey1, key2: e.ShopKey2}] = e
	}
	for k := range cat.keyItemsByCat {
		sort.Slice(cat.keyItemsByCat[k], func(i, j int) bool {
			return cat.keyItemsByCat[k][i].ShopKey2 < cat.keyItemsByCat[k][j].ShopKey2
		})
	}
	return &cat, nil
}
