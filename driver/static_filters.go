//go:build windows

package driver

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	A "github.com/wiresock/ndisapi-go/v2"
)

// ErrFilterNotFound is returned by StaticFilters.RemoveFilterById if there is nothing to remove.
var ErrFilterNotFound = errors.New("no filter has this unique ID")

// StaticFilters manages the static filter table of the driver.
//
// The driver removes a filter with a ProcessID on its own when that process exits, and other applications
// may change the table too. Filters is not updated in these cases, call Sync to do so. The filters are
// tracked by their unique IDs, so changing or removing one of them never affects a different one. Filters
// that LoadTable has found without such an ID cannot be removed until StoreTable has given them one.
//
// StaticFilters has no lock. Its methods and Filters must not be used by several goroutines at the same time.
type StaticFilters struct {
	*A.NdisApi
	Filters []Filter
}

// NewStaticFilters constructs a StaticFilters. It fails if the driver is older than version 3.7.1, because
// such drivers use a different filter structure.
func NewStaticFilters(api *A.NdisApi, filterCache, fragmentCache bool) (*StaticFilters, error) {
	if !api.IsDriverLoaded() {
		return nil, fmt.Errorf("windows packet filter driver is not available")
	}

	version, err := api.GetVersion()
	if err != nil {
		return nil, fmt.Errorf("failed to get the driver version: %v", err)
	}
	if err := checkDriverVersion(version); err != nil {
		return nil, err
	}

	staticFilter := &StaticFilters{
		NdisApi: api,
		Filters: []Filter{},
	}

	err = api.SetPacketFilterCacheState(filterCache)
	if err != nil {
		return nil, fmt.Errorf("failed to set packet filter cache state: %v", err)
	}

	err = api.SetPacketFragmentCacheState(fragmentCache)
	if err != nil {
		return nil, fmt.Errorf("failed to set packet fragment cache state: %v", err)
	}

	return staticFilter, nil
}

// checkDriverVersion returns an error if the driver does not support the current StaticFilter structure.
func checkDriverVersion(version uint32) error {
	// Version 3.7.1 is reported as 0x07013000: the minor version, the revision, and then the major version.
	major, minor, revision := version>>12&0xF, version>>24, version>>16&0xFF
	if major<<16|minor<<8|revision < 0x030701 {
		return fmt.Errorf("static filters require driver version 3.7.1 or later, but version %d.%d.%d is installed", major, minor, revision)
	}
	return nil
}

// Close removes all filters from the driver, including those of other applications. If this fails, Filters is
// not changed and Close can be called again.
func (f *StaticFilters) Close() error {
	if err := f.ResetPacketFilterTable(); err != nil {
		return fmt.Errorf("failed to reset the filter table: %w", err)
	}
	f.Filters = []Filter{}
	return nil
}

// AddFilterFront adds a filter to the front of the filter list. If it returns an error, the list is not changed.
func (f *StaticFilters) AddFilterFront(filter *Filter) error {
	added, entries, err := f.prepare(filter)
	if err != nil {
		return err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if err := f.NdisApi.AddStaticFilterFront(&entries[i]); err != nil {
			return f.withdrawAfter(fmt.Errorf("failed to add the filter: %w", err), entries[i+1:])
		}
	}
	f.Filters = append([]Filter{added}, f.Filters...)
	return nil
}

// AddFilterBack adds a filter to the back of the filter list. If it returns an error, the list is not changed.
func (f *StaticFilters) AddFilterBack(filter *Filter) error {
	added, entries, err := f.prepare(filter)
	if err != nil {
		return err
	}
	for i := range entries {
		if err := f.NdisApi.AddStaticFilterBack(&entries[i]); err != nil {
			return f.withdrawAfter(fmt.Errorf("failed to add the filter: %w", err), entries[:i])
		}
	}
	f.Filters = append(f.Filters, added)
	return nil
}

// InsertFilter inserts a filter at the specified position in the filter list. If it returns an error, the list is
// not changed.
func (f *StaticFilters) InsertFilter(filter *Filter, position int) error {
	switch {
	case position < 0 || position > len(f.Filters):
		return errInvalidPosition
	case position == 0:
		return f.AddFilterFront(filter)
	case position == len(f.Filters):
		return f.AddFilterBack(filter)
	}

	added, entries, err := f.prepare(filter)
	if err != nil {
		return err
	}
	if err := f.insertEntries(entries, position); err != nil {
		return err
	}

	filters := append([]Filter(nil), f.Filters[:position]...)
	f.Filters = append(append(filters, added), f.Filters[position:]...)
	return nil
}

// insertEntries puts entries in front of the first filter at or after position that the driver still has. It
// fails if the driver has the filters before and after position in a different order than the list.
func (f *StaticFilters) insertEntries(entries []A.StaticFilter, position int) error {
	// The driver only inserts by index, which is wrong if a process exits or another application changes the
	// table after it was read. This is rare, so the result is checked and the insertion is repeated if needed.
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		table, err := f.readTable()
		if err != nil {
			return err
		}
		if containsID(table, entries) {
			return errDuplicateID
		}
		located := f.locate(table)
		index := firstEntry(located[position:])
		if index >= 0 && lastEntry(located[:position]) > index {
			return errDifferentOrder
		}

		var added []A.StaticFilter
		for i := range entries {
			entry := entries[i]
			if index < 0 {
				err = f.NdisApi.AddStaticFilterBack(&entry)
			} else {
				entry = entries[len(entries)-1-i] // each one goes in front of the previous one
				err = f.NdisApi.InsertStaticFilter(&entry, uint32(index))
			}
			if err != nil {
				err = fmt.Errorf("failed to insert the filter: %w", err)
				break // the index may be out of range by now
			}
			added = append(added, entry)
		}

		if err == nil {
			if table, err = f.readTable(); err != nil {
				return f.withdrawAfter(err, added)
			}
			located = f.locate(table)
			first := findEntry(table, &entries[0])
			last := findEntry(table, &entries[len(entries)-1])
			next := firstEntry(located[position:])
			if first > lastEntry(located[:position]) && last >= first && (next < 0 || last < next) {
				return nil
			}
			err = errTableChanges
		}
		if withdrawErr := f.withdrawEntries(added); withdrawErr != nil {
			return leftBehind(err, withdrawErr)
		}
		lastErr = err
	}
	return lastErr
}

// withdrawEntries removes entries that were just added and returns an error if any of them is left. An entry that
// cannot be removed without one of another application is left behind.
func (f *StaticFilters) withdrawEntries(added []A.StaticFilter) error {
	var firstErr error
	for i := len(added) - 1; i >= 0; i-- {
		if _, err := f.removeEntries(added[i : i+1]); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// withdrawAfter removes entries that were just added because of the given error, and returns that error.
func (f *StaticFilters) withdrawAfter(err error, added []A.StaticFilter) error {
	if withdrawErr := f.withdrawEntries(added); withdrawErr != nil {
		return leftBehind(err, withdrawErr)
	}
	return err
}

// leftBehind adds to an error that the driver still has a part of the filter.
func leftBehind(err, withdrawErr error) error {
	return fmt.Errorf("%w; a part of the filter is left in the driver: %v", err, withdrawErr)
}

// removeEntries removes the given entries and returns an error if any of them is left. An entry with the same ID
// but different conditions is not one of them: the ID was used again after the original entry was gone. Nothing is
// removed if the driver has several entries with one of the IDs, because it only removes all of them at once. If it
// fails, it also returns the entries that the driver may still have.
//
// The driver cannot compare the conditions itself, so this is not safe against a change between the two requests.
func (f *StaticFilters) removeEntries(entries []A.StaticFilter) (left []A.StaticFilter, err error) {
	table, err := f.readTable()
	if err != nil {
		return entries, err
	}
	var found []A.StaticFilter
	for i := range entries {
		if findEntry(table, &entries[i]) < 0 || containsEntry(found, &entries[i]) {
			continue
		}
		if entries[i].ValidFields&A.FILTER_ID_VALID == 0 {
			return entries, errNoID
		}
		if countID(table, entries[i].UniqueFilterID) > 1 {
			return entries, errAmbiguousID
		}
		found = append(found, entries[i])
	}

	// The IPv6 entry goes first, so that a part that is left can still be found by the ID of the filter.
	for i := len(found) - 1; i >= 0; i-- {
		deleteErr := f.NdisApi.DeleteStaticFilterById(found[i].UniqueFilterID)
		if deleteErr == nil {
			continue
		}
		// It may be gone already, for example because its process has exited.
		if table, err = f.readTable(); err != nil || countID(table, found[i].UniqueFilterID) > 0 {
			return found[:i+1], fmt.Errorf("failed to remove the filter: %w", deleteErr)
		}
	}
	return nil, nil
}

// RemoveFilter removes a filter at the specified position in the filter list. It also succeeds if the
// driver does not have the filter any more, even if another application uses its ID by now.
//
// It fails for a filter that was loaded without a unique ID, that is one set by an application that does not
// use such IDs. The driver could only remove it by its index, which may belong to a different filter by the
// time of the request. It also fails if another filter in the driver has the same unique ID, because the driver
// would remove both. Call LoadTable and StoreTable before to replace the table with one where every filter has an
// ID of its own.
//
// The driver cannot check a filter and remove it in one step. If another application replaces the filter with one
// that has the same ID in between, that one is removed.
func (f *StaticFilters) RemoveFilter(position int) error {
	if position < 0 || position >= len(f.Filters) {
		return errInvalidPosition
	}

	if _, err := f.removeEntries(f.Filters[position].entries); err != nil {
		return err
	}
	f.Filters = append(f.Filters[:position], f.Filters[position+1:]...)
	return nil
}

// RemoveFilterById removes the filter with the given UniqueFilterID. The filter does not have to be in the list,
// for example if it was added before the application was restarted. The ID is all that identifies it then, so it
// must not be used by other applications. Like RemoveFilter, it fails if several filters in the driver have it. It
// returns ErrFilterNotFound if neither the driver nor the list has a filter with this ID.
//
// The IPv6 entry of a filter that applies to both IP versions is only removed if it matches the other entry. If
// it is the only one left, it has to be removed by its own ID, which is the one of the filter with the highest bit
// set.
//
// LoadTable lists the two entries as separate filters if another one is between them. If only one of them can be
// removed, RemoveFilterById returns an error, and the list no longer has the IPv6 entry if it was the one that was
// removed. Call RemoveFilterById again to retry.
func (f *StaticFilters) RemoveFilterById(uniqueFilterID uint64) error {
	if uniqueFilterID == 0 {
		return ErrFilterNotFound
	}
	table, err := f.readTable()
	if err != nil {
		return err
	}

	// Collect everything first, so that either all or nothing is removed if an ID is not unique.
	var removed []A.StaticFilter
	var loaded []A.StaticFilter // those in removed that may have an IPv6 entry elsewhere
	matches := make([]bool, len(f.Filters))
	matched := false
	for i := range f.Filters {
		filter := &f.Filters[i]
		// A generated ID is only known from the driver entries.
		matches[i] = len(filter.entries) == 0 && filter.UniqueFilterID == uniqueFilterID
		for j := range filter.entries {
			matches[i] = matches[i] || hasID(&filter.entries[j], uniqueFilterID)
		}
		if matches[i] {
			matched = true
			removed = append(removed, filter.entries...)
			if filter.StaticFilter != nil {
				loaded = append(loaded, filter.entries...)
			}
		}
	}
	if len(removed) == 0 {
		// If the list has the filter and the driver has a different one with this ID by now, that one is of another
		// application. Otherwise, the ID is all there is.
		for i := range table.StaticFilters {
			if hasID(&table.StaticFilters[i], uniqueFilterID) {
				removed = append(removed, withoutStatistics(&table.StaticFilters[i]))
				loaded = removed
				break
			}
		}
	}
	if len(removed) == 0 && !matched {
		return ErrFilterNotFound
	}

	// The IPv6 entry is a filter of its own if the table was loaded without the other one next to it. This does not
	// depend on what the driver still has, because the IPv6 entry may already have been removed from there.
	for i := range loaded {
		companion := companionOf(&loaded[i])
		if companion == nil {
			continue
		}
		for i := range f.Filters {
			if len(f.Filters[i].entries) == 1 && f.Filters[i].entries[0] == *companion {
				matches[i] = true
			}
		}
		if !containsEntry(removed, companion) {
			removed = append(removed, *companion)
		}
	}

	remaining, err := f.removeEntries(removed)
	filters := make([]Filter, 0, len(f.Filters))
	for i := range f.Filters {
		keep := !matches[i]
		if err != nil {
			// An IPv6 entry that is gone must not come back with StoreTable. The other one stays in the list as long
			// as the driver may have any of them, because only its ID tells that they belong together.
			keep = keep || len(f.Filters[i].entries) == 0
			for j := range f.Filters[i].entries {
				entry := &f.Filters[i].entries[j]
				companion := companionOf(entry)
				keep = keep || containsEntry(remaining, entry) || companion != nil && containsEntry(remaining, companion)
			}
		}
		if keep {
			filters = append(filters, f.Filters[i])
		}
	}
	f.Filters = filters
	return err
}

// hasID reports whether a driver entry has the given unique ID.
func hasID(entry *A.StaticFilter, id uint64) bool {
	return entry.ValidFields&A.FILTER_ID_VALID != 0 && entry.UniqueFilterID == id
}

// containsEntry reports whether the given entries without statistics include another one.
func containsEntry(entries []A.StaticFilter, entry *A.StaticFilter) bool {
	for i := range entries {
		if entries[i] == *entry {
			return true
		}
	}
	return false
}

// RemoveFiltersIf removes filters from the list based on a predicate. Filters that RemoveFilter fails to
// remove stay in the list. It goes through all filters and returns the first error.
func (f *StaticFilters) RemoveFiltersIf(predicate func(*Filter) bool) error {
	var firstErr error
	for i := 0; i < len(f.Filters); {
		if predicate(&f.Filters[i]) {
			err := f.RemoveFilter(i)
			if err == nil {
				continue // the following filters have moved up
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		i++
	}
	return firstErr
}

// Contains checks if a filter is present in the list.
func (f *StaticFilters) Contains(filter *Filter) bool {
	for i := range f.Filters {
		if f.Filters[i].Equal(filter) {
			return true
		}
	}
	return false
}

// Sync drops the filters that the driver does not have any more from the list, such as those of processes
// that have exited. Unlike LoadTable it does not add filters set by other applications.
func (f *StaticFilters) Sync() error {
	table, err := f.readTable()
	if err != nil {
		return err
	}
	filters := make([]Filter, 0, len(f.Filters))
	for i, entries := range f.locate(table) {
		if len(entries) > 0 {
			filters = append(filters, f.Filters[i])
		}
	}
	f.Filters = filters
	return nil
}

// StoreTable replaces the filter table of the driver with the current filter list, and gives every filter a
// unique ID. Filters of processes that have exited are stored again, unless they are dropped with Sync first.
// If filters were loaded with conflicting IDs, which the driver allows, only one of them keeps its ID. It fails if
// the UniqueFilterID of a filter was changed to an ID that another one has.
func (f *StaticFilters) StoreTable() error {
	// The driver refuses an empty table, it has to be reset instead.
	if len(f.Filters) == 0 {
		if err := f.ResetPacketFilterTable(); err != nil {
			return fmt.Errorf("failed to reset filter table: %v", err)
		}
		return nil
	}

	filters := append([]Filter(nil), f.Filters...)
	entries := make([][]A.StaticFilter, len(filters))
	ids := make([]uint64, len(filters))
	used := make(map[uint64]bool)
	loaded := make(map[uint64]bool) // the IDs in used that a filter was loaded with
	for i := range filters {
		var err error
		if entries[i], err = toStaticFilters(&filters[i]); err != nil {
			return fmt.Errorf("invalid filter %d: %v", i, err)
		}
		id := filters[i].UniqueFilterID
		if id&companionIDFlag != 0 && (len(entries[i]) > 1 || !filters[i].hasLoadedID(id)) {
			return fmt.Errorf("invalid filter %d: %v", i, errReservedID)
		}
		if id == 0 {
			id = filters[i].hiddenID()
		}
		if len(entries[i]) > 1 && id&companionIDFlag != 0 {
			id = 0
		}
		// Two filters may only have the same ID if they were loaded with it. Otherwise one of them was changed, and
		// the other one must not lose its ID without an error.
		claimed := claimedIDs(id, len(entries[i]))
		for _, c := range claimed {
			if used[c] {
				if !loaded[c] || !filters[i].hasLoadedID(c) {
					return fmt.Errorf("invalid filter %d: %v", i, errDuplicateID)
				}
				id = 0
			}
		}
		if id == 0 {
			filters[i].UniqueFilterID = 0
			continue
		}
		ids[i] = id
		for _, c := range claimed {
			used[c], loaded[c] = true, filters[i].hasLoadedID(c)
		}
	}

	table := &A.StaticFilterTable{}
	for i := range filters {
		if err := assignIDs(&filters[i], entries[i], ids[i], used); err != nil {
			return fmt.Errorf("invalid filter %d: %v", i, err)
		}
		table.StaticFilters = append(table.StaticFilters, entries[i]...)
	}
	table.TableSize = uint32(len(table.StaticFilters))

	if err := f.SetPacketFilterTable(table); err != nil {
		return fmt.Errorf("failed to store filter table: %v", err)
	}
	f.Filters = filters

	return nil
}

// hasLoadedID reports whether the filter was loaded with the given unique ID, or has it without showing it.
func (f *Filter) hasLoadedID(id uint64) bool {
	for i := range f.entries {
		if f.entries[i].ValidFields&A.FILTER_ID_VALID != 0 && f.entries[i].UniqueFilterID == id {
			return f.StaticFilter != nil || f.UniqueFilterID == 0
		}
	}
	return false
}

// hiddenID returns the unique ID in the driver of a filter without a UniqueFilterID, if StoreTable has to keep it.
func (f *Filter) hiddenID() uint64 {
	if len(f.entries) > 0 && f.entries[0].ValidFields&A.FILTER_ID_VALID != 0 {
		if id := f.entries[0].UniqueFilterID; isGeneratedID(id) || id&companionIDFlag != 0 {
			return id
		}
	}
	return 0
}

// claimedIDs returns the unique IDs of the driver entries of a filter with the given ID.
func claimedIDs(id uint64, entries int) []uint64 {
	if id == 0 {
		return nil
	}
	if entries > 1 {
		return []uint64{id, id | companionIDFlag}
	}
	return []uint64{id}
}

// LoadTable loads the filter table from the driver. An empty table is not an error.
//
// A Filter cannot express every condition of the driver, for example ranges of addresses, TCP flags and
// ICMP types. Such conditions are kept in Filter.StaticFilter and are stored again by StoreTable.
func (f *StaticFilters) LoadTable() (*A.StaticFilterTable, error) {
	table, err := f.readTable()
	if err != nil {
		return nil, err
	}

	// Rebuild the filters list.
	f.Filters = make([]Filter, 0, len(table.StaticFilters))
	for i := range table.StaticFilters {
		entry := table.StaticFilters[i]
		if last := len(f.Filters) - 1; last >= 0 && isIPv6Companion(&f.Filters[last], &entry) {
			filter := &f.Filters[last]
			filter.SourceAddress = net.IPNet{}
			filter.entries = append(filter.entries, withoutStatistics(&entry))
			continue
		}
		f.Filters = append(f.Filters, *fromStaticFilter(&entry))
	}

	return table, nil
}

// readTable returns the complete filter table of the driver. The table may change between the requests for its
// size and for its contents, so there is some spare room. A table that fills all of it may be incomplete.
func (f *StaticFilters) readTable() (*A.StaticFilterTable, error) {
	for spare := uint32(16); spare <= 4096; spare *= 4 {
		tableSize, err := f.GetPacketFilterTableSize()
		if err != nil {
			return nil, fmt.Errorf("failed to get the filter table: %w", err)
		}
		if tableSize == 0 {
			return &A.StaticFilterTable{}, nil
		}
		table, err := f.GetPacketFilterTable(tableSize + spare)
		if err != nil {
			return nil, fmt.Errorf("failed to get the filter table: %w", err)
		}
		if table.TableSize < tableSize+spare {
			return table, nil
		}
	}
	return nil, errors.New("failed to get the filter table: it keeps growing")
}

// locate returns the indexes of the entries of each filter in a table read from the driver.
func (f *StaticFilters) locate(table *A.StaticFilterTable) [][]int {
	result := make([][]int, len(f.Filters))
	used := make([]bool, len(table.StaticFilters))
	for i := range f.Filters {
		for j := range f.Filters[i].entries {
			for index := range table.StaticFilters {
				if !used[index] && isSameEntry(&table.StaticFilters[index], &f.Filters[i].entries[j]) {
					used[index] = true
					result[i] = append(result[i], index)
					break
				}
			}
		}
	}
	return result
}

// isSameEntry reports whether an entry read from the driver is the given one, which has no statistics.
func isSameEntry(stored, entry *A.StaticFilter) bool {
	return stored.UniqueFilterID == entry.UniqueFilterID && withoutStatistics(stored) == *entry
}

// findEntry returns the index of the given entry in a table read from the driver or -1.
func findEntry(table *A.StaticFilterTable, entry *A.StaticFilter) int {
	for i := range table.StaticFilters {
		if isSameEntry(&table.StaticFilters[i], entry) {
			return i
		}
	}
	return -1
}

// countID returns the number of table entries with the given unique ID.
func countID(table *A.StaticFilterTable, id uint64) int {
	count := 0
	for i := range table.StaticFilters {
		if hasID(&table.StaticFilters[i], id) {
			count++
		}
	}
	return count
}

// containsID reports whether the table has an entry with the unique ID of one of the given entries.
func containsID(table *A.StaticFilterTable, entries []A.StaticFilter) bool {
	for i := range entries {
		if countID(table, entries[i].UniqueFilterID) > 0 {
			return true
		}
	}
	return false
}

// firstEntry returns the lowest of the located indexes or -1.
func firstEntry(located [][]int) int {
	first := -1
	for _, entries := range located {
		for _, index := range entries {
			if first < 0 || index < first {
				first = index
			}
		}
	}
	return first
}

// lastEntry returns the highest of the located indexes or -1.
func lastEntry(located [][]int) int {
	last := -1
	for _, entries := range located {
		for _, index := range entries {
			if index > last {
				last = index
			}
		}
	}
	return last
}

func withoutStatistics(entry *A.StaticFilter) A.StaticFilter {
	result := *entry
	result.LastReset, result.PacketsIn, result.BytesIn, result.PacketsOut, result.BytesOut = 0, 0, 0, 0, 0
	return result
}

// prepare returns a copy of a filter to be added to the list, and its driver entries.
func (f *StaticFilters) prepare(filter *Filter) (Filter, []A.StaticFilter, error) {
	if filter.UniqueFilterID&companionIDFlag != 0 {
		return Filter{}, nil, errReservedID
	}
	used := make(map[uint64]bool)
	for i := range f.Filters {
		if id := f.Filters[i].UniqueFilterID; id != 0 && id == filter.UniqueFilterID {
			return Filter{}, nil, errDuplicateID
		}
		for _, entry := range f.Filters[i].entries {
			if entry.ValidFields&A.FILTER_ID_VALID != 0 {
				used[entry.UniqueFilterID] = true
			}
		}
	}
	added := *filter
	added.entries = nil // may be a copy of a filter in the list
	entries, err := toStaticFilters(&added)
	if err != nil {
		return Filter{}, nil, err
	}
	for _, id := range claimedIDs(filter.UniqueFilterID, len(entries)) {
		if used[id] {
			return Filter{}, nil, errDuplicateID
		}
	}
	if err := assignIDs(&added, entries, filter.UniqueFilterID, used); err != nil {
		return Filter{}, nil, err
	}
	if filter.UniqueFilterID != 0 {
		// The filter may have been added by another application, or before this one was restarted.
		table, err := f.readTable()
		if err != nil {
			return Filter{}, nil, err
		}
		if containsID(table, entries) {
			return Filter{}, nil, errDuplicateID
		}
	}
	return added, entries, nil
}

// Filters without a UniqueFilterID get a random one, which has this value in its upper half. The second
// entry of a filter that applies to both IP versions has the ID of the first one and this bit, so that it can
// always be found by the ID of the filter.
const (
	generatedIDPrefix = 0x4E444753 // "NDGS"
	companionIDFlag   = 1 << 63
)

func isGeneratedID(id uint64) bool {
	return id&^companionIDFlag>>32 == generatedIDPrefix
}

// isCompanionEntry reports whether an entry looks like the second one of a filter for both IP versions. Other
// applications may use the same bit, but hardly for such an entry.
func isCompanionEntry(entry *A.StaticFilter) bool {
	if entry.ValidFields&A.FILTER_ID_VALID == 0 || entry.UniqueFilterID&companionIDFlag == 0 || entry.ValidFields&A.NETWORK_LAYER_VALID == 0 {
		return false
	}
	ipv6 := entry.NetworkFilter.GetIPv6()
	return ipv6 != nil && ipv6.ValidFields == A.IP_V6_FILTER_PROTOCOL
}

// companionOf returns the IPv6 entry, without statistics, of the filter for both IP versions that has the given
// entry as its first one. It returns nil if the entry cannot be the first one of such a filter.
func companionOf(first *A.StaticFilter) *A.StaticFilter {
	if first.ValidFields&A.FILTER_ID_VALID == 0 || first.UniqueFilterID&companionIDFlag != 0 {
		return nil
	}
	merged := fromStaticFilter(first)
	merged.SourceAddress = net.IPNet{}
	entries, err := toStaticFilters(merged)
	if err != nil || len(entries) != 2 {
		return nil
	}
	for i := range entries {
		entries[i].ValidFields |= A.FILTER_ID_VALID
		entries[i].UniqueFilterID = first.UniqueFilterID
	}
	if entries[0] != withoutStatistics(first) {
		return nil
	}
	entries[1].UniqueFilterID |= companionIDFlag
	return &entries[1]
}

// isIPv6Companion reports whether an entry read from the driver is the second one of a filter that was read
// from the driver as well.
func isIPv6Companion(first *Filter, entry *A.StaticFilter) bool {
	if first.StaticFilter == nil || len(first.entries) != 1 || !isCompanionEntry(entry) {
		return false
	}
	companion := companionOf(&first.entries[0])
	return companion != nil && *companion == withoutStatistics(entry)
}

// assignIDs gives the driver entries of a filter the given unique ID, or a generated one that is not in used if it
// is 0. It stores a copy of the entries in the filter.
func assignIDs(filter *Filter, entries []A.StaticFilter, id uint64, used map[uint64]bool) error {
	for id == 0 {
		var random [4]byte
		if _, err := rand.Read(random[:]); err != nil {
			return fmt.Errorf("failed to generate a filter ID: %v", err)
		}
		id = generatedIDPrefix<<32 | uint64(binary.LittleEndian.Uint32(random[:]))
		for _, c := range claimedIDs(id, len(entries)) {
			if used[c] {
				id = 0
			}
		}
	}

	filter.entries = make([]A.StaticFilter, len(entries))
	for i := range entries {
		used[id] = true
		entries[i].ValidFields |= A.FILTER_ID_VALID
		entries[i].UniqueFilterID = id
		filter.entries[i] = withoutStatistics(&entries[i])
		id |= companionIDFlag
	}
	return nil
}

const (
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86DD
)

var (
	errInvalidPosition  = errors.New("filter position is out of range")
	errNoID             = errors.New("the filter has no unique ID in the driver")
	errAmbiguousID      = errors.New("several filters in the driver have this unique ID")
	errDifferentOrder   = errors.New("the driver has the filters in a different order than the list")
	errTableChanges     = errors.New("the filter table was changed during the insertion")
	errInvalidAddress   = errors.New("invalid address or mask")
	errMixedVersions    = errors.New("source and destination addresses are of different IP versions")
	errDuplicateID      = errors.New("unique filter ID is already in use")
	errReservedID       = errors.New("unique filter ID must not have the highest bit set")
	errUnsupportedLayer = errors.New("conditions loaded from the driver cannot be changed this way")
)

// networkSelectors returns the IP versions a filter with network conditions applies to. The driver matches
// a single version per entry, so a filter that only sets the protocol needs an entry for each of them.
func networkSelectors(filter *Filter) ([]uint32, error) {
	var selector uint32
	for _, address := range []net.IP{filter.SourceAddress.IP, filter.DestinationAddress.IP} {
		if address == nil {
			continue
		}
		version := uint32(A.IPV6)
		if address.To4() != nil {
			version = A.IPV4
		}
		if selector != 0 && selector != version {
			return nil, errMixedVersions
		}
		selector = version
	}

	switch {
	case selector != 0:
		return []uint32{selector}, nil
	case filter.EthernetType == etherTypeIPv4:
		return []uint32{A.IPV4}, nil
	case filter.EthernetType == etherTypeIPv6:
		return []uint32{A.IPV6}, nil
	}
	return []uint32{A.IPV4, A.IPV6}, nil
}

// setIPv4Conditions sets the conditions that differ from the loaded filter.
func setIPv4Conditions(ipv4 *A.IPv4Filter, filter, loaded *Filter) error {
	for _, address := range []struct {
		flag        uint32
		value, was  net.IPNet
		destination *A.IPv4Address
	}{
		{A.IP_V4_FILTER_SRC_ADDRESS, filter.SourceAddress, loaded.SourceAddress, &ipv4.SourceAddress},
		{A.IP_V4_FILTER_DEST_ADDRESS, filter.DestinationAddress, loaded.DestinationAddress, &ipv4.DestinationAddress},
	} {
		if ipv4.ValidFields&address.flag != 0 && sameNetwork(address.value, address.was) {
			continue
		}
		ipv4.ValidFields &^= address.flag
		*address.destination = A.IPv4Address{}
		if address.value.IP != nil {
			converted := A.IPv4AddressFromIP(address.value)
			if converted == nil {
				return errInvalidAddress
			}
			ipv4.ValidFields |= address.flag
			*address.destination = *converted
		}
	}

	if filter.Protocol != loaded.Protocol || ipv4.ValidFields&A.IP_V4_FILTER_PROTOCOL == 0 {
		ipv4.ValidFields &^= A.IP_V4_FILTER_PROTOCOL
		ipv4.Protocol = filter.Protocol
		if filter.Protocol > 0 {
			ipv4.ValidFields |= A.IP_V4_FILTER_PROTOCOL
		}
	}
	return nil
}

// setIPv6Conditions sets the conditions that differ from the loaded filter.
func setIPv6Conditions(ipv6 *A.IPv6Filter, filter, loaded *Filter) error {
	for _, address := range []struct {
		flag        uint32
		value, was  net.IPNet
		destination *A.IPv6Address
	}{
		{A.IP_V6_FILTER_SRC_ADDRESS, filter.SourceAddress, loaded.SourceAddress, &ipv6.SourceAddress},
		{A.IP_V6_FILTER_DEST_ADDRESS, filter.DestinationAddress, loaded.DestinationAddress, &ipv6.DestinationAddress},
	} {
		if ipv6.ValidFields&address.flag != 0 && sameNetwork(address.value, address.was) {
			continue
		}
		ipv6.ValidFields &^= address.flag
		*address.destination = A.IPv6Address{}
		if address.value.IP != nil {
			converted := A.IPv6AddressFromIP(address.value)
			if converted == nil {
				return errInvalidAddress
			}
			ipv6.ValidFields |= address.flag
			*address.destination = *converted
		}
	}

	if filter.Protocol != loaded.Protocol || ipv6.ValidFields&A.IP_V6_FILTER_PROTOCOL == 0 {
		ipv6.ValidFields &^= A.IP_V6_FILTER_PROTOCOL
		ipv6.Protocol = filter.Protocol
		if filter.Protocol > 0 {
			ipv6.ValidFields |= A.IP_V6_FILTER_PROTOCOL
		}
	}
	return nil
}

// toStaticFilters converts a filter to driver entries. There are two of them if the filter needs one for
// each IP version. The conditions of a filter loaded from the driver are only touched where the filter has
// been changed since, so that the ones a Filter cannot express are never lost.
func toStaticFilters(filter *Filter) ([]A.StaticFilter, error) {
	var staticFilter A.StaticFilter
	loaded := &Filter{}
	isNew := filter.StaticFilter == nil
	if !isNew {
		staticFilter = withoutStatistics(filter.StaticFilter)
		loaded = fromStaticFilter(&staticFilter)
	}
	staticFilter.Adapter = filter.AdapterHandle

	// Direction
	if isNew || filter.Direction != loaded.Direction {
		switch filter.Direction {
		case PacketDirectionIn:
			staticFilter.DirectionFlags = A.PACKET_FLAG_ON_RECEIVE
		case PacketDirectionOut:
			staticFilter.DirectionFlags = A.PACKET_FLAG_ON_SEND
		case PacketDirectionBoth:
			staticFilter.DirectionFlags = A.PACKET_FLAG_ON_SEND | A.PACKET_FLAG_ON_RECEIVE
		}
	}

	// Action
	if isNew || filter.Action != loaded.Action {
		switch filter.Action {
		case A.FilterActionPass:
			staticFilter.FilterAction = A.FILTER_PACKET_PASS
		case A.FilterActionDrop:
			staticFilter.FilterAction = A.FILTER_PACKET_DROP
		case A.FilterActionRedirect:
			staticFilter.FilterAction = A.FILTER_PACKET_REDIRECT
		case A.FilterActionPassRedirect:
			staticFilter.FilterAction = A.FILTER_PACKET_PASS_RDR
		case A.FilterActionDropRedirect:
			staticFilter.FilterAction = A.FILTER_PACKET_DROP_RDR
		}
	}

	// Data Link Layer
	if !bytes.Equal(filter.SourceMacAddress, loaded.SourceMacAddress) ||
		!bytes.Equal(filter.DestinationMacAddress, loaded.DestinationMacAddress) || filter.EthernetType != loaded.EthernetType {
		if staticFilter.ValidFields&A.DATA_LINK_LAYER_VALID != 0 && staticFilter.DataLinkFilter.Selector != A.ETH_802_3 {
			return nil, errUnsupportedLayer
		}
		staticFilter.ValidFields &^= A.DATA_LINK_LAYER_VALID
		staticFilter.DataLinkFilter = A.DataLinkLayerFilter{}
		ethernet := &staticFilter.DataLinkFilter.Eth8023Filter

		if srcHWAddr := filter.SourceMacAddress; srcHWAddr != nil {
			ethernet.ValidFields |= A.ETH_802_3_SRC_ADDRESS
			copy(ethernet.SourceAddress[:], srcHWAddr)
		}
		if destHWAddr := filter.DestinationMacAddress; destHWAddr != nil {
			ethernet.ValidFields |= A.ETH_802_3_DEST_ADDRESS
			copy(ethernet.DestinationAddress[:], destHWAddr)
		}
		if ethernetType := filter.EthernetType; ethernetType > 0 {
			ethernet.ValidFields |= A.ETH_802_3_PROTOCOL
			ethernet.Protocol = ethernetType
		}
		if ethernet.ValidFields != 0 {
			staticFilter.ValidFields |= A.DATA_LINK_LAYER_VALID
			staticFilter.DataLinkFilter.Selector = A.ETH_802_3
		}
	}

	// Transport Layer
	if filter.SourcePort != loaded.SourcePort || filter.DestinationPort != loaded.DestinationPort {
		var ports A.TCPUDPFilter
		if staticFilter.ValidFields&A.TRANSPORT_LAYER_VALID != 0 {
			current := staticFilter.TransportFilter.GetTCPUDP()
			if current == nil {
				return nil, errUnsupportedLayer
			}
			ports = *current
		}
		if filter.SourcePort != loaded.SourcePort {
			ports.ValidFields &^= A.TCPUDP_SRC_PORT
			ports.SourcePort = A.PortRange{StartRange: filter.SourcePort[0], EndRange: filter.SourcePort[1]}
			if filter.SourcePort != [2]uint16{} {
				ports.ValidFields |= A.TCPUDP_SRC_PORT
			}
		}
		if filter.DestinationPort != loaded.DestinationPort {
			ports.ValidFields &^= A.TCPUDP_DEST_PORT
			ports.DestinationPort = A.PortRange{StartRange: filter.DestinationPort[0], EndRange: filter.DestinationPort[1]}
			if filter.DestinationPort != [2]uint16{} {
				ports.ValidFields |= A.TCPUDP_DEST_PORT
			}
		}
		staticFilter.ValidFields &^= A.TRANSPORT_LAYER_VALID
		staticFilter.TransportFilter = A.TransportLayerFilter{}
		if ports.ValidFields != 0 {
			staticFilter.ValidFields |= A.TRANSPORT_LAYER_VALID
			staticFilter.TransportFilter.SetTCPUDP(ports)
		}
	}

	if isNew || filter.ProcessID != loaded.ProcessID {
		staticFilter.ValidFields &^= A.PROCESS_ID_VALID
		staticFilter.ProcessID = filter.ProcessID
		if filter.ProcessID != 0 {
			staticFilter.ValidFields |= A.PROCESS_ID_VALID
		}
	}
	staticFilter.ValidFields &^= A.FILTER_ID_VALID
	staticFilter.UniqueFilterID = filter.UniqueFilterID
	if filter.UniqueFilterID != 0 {
		staticFilter.ValidFields |= A.FILTER_ID_VALID
	}

	// Network Layer. The EtherType can select the IP version too, see networkSelectors.
	if filter.EthernetType == loaded.EthernetType && sameNetwork(filter.SourceAddress, loaded.SourceAddress) &&
		sameNetwork(filter.DestinationAddress, loaded.DestinationAddress) && filter.Protocol == loaded.Protocol {
		return []A.StaticFilter{staticFilter}, nil
	}

	network := staticFilter.NetworkFilter
	if staticFilter.ValidFields&A.NETWORK_LAYER_VALID == 0 {
		network = A.NetworkLayerFilter{}
	} else if network.Selector != A.IPV4 && network.Selector != A.IPV6 {
		return nil, errUnsupportedLayer
	}
	staticFilter.ValidFields &^= A.NETWORK_LAYER_VALID
	staticFilter.NetworkFilter = A.NetworkLayerFilter{}
	if filter.SourceAddress.IP == nil && filter.DestinationAddress.IP == nil && filter.Protocol == 0 {
		return []A.StaticFilter{staticFilter}, nil
	}

	selectors, err := networkSelectors(filter)
	if err != nil {
		return nil, err
	}
	var staticFilters []A.StaticFilter
	for _, selector := range selectors {
		entry := staticFilter
		entry.ValidFields |= A.NETWORK_LAYER_VALID
		if selector == A.IPV4 {
			var ipv4 A.IPv4Filter
			if current := network.GetIPv4(); current != nil {
				ipv4 = *current
			}
			if err := setIPv4Conditions(&ipv4, filter, loaded); err != nil {
				return nil, err
			}
			entry.NetworkFilter.SetIPv4(ipv4)
		} else {
			var ipv6 A.IPv6Filter
			if current := network.GetIPv6(); current != nil {
				ipv6 = *current
			}
			if err := setIPv6Conditions(&ipv6, filter, loaded); err != nil {
				return nil, err
			}
			entry.NetworkFilter.SetIPv6(ipv6)
		}
		staticFilters = append(staticFilters, entry)
	}
	return staticFilters, nil
}

// fromStaticFilter converts a driver entry to a Filter instance.
func fromStaticFilter(staticFilter *A.StaticFilter) *Filter {
	var filter Filter
	filter.AdapterHandle = staticFilter.Adapter

	// Direction
	if staticFilter.DirectionFlags&A.PACKET_FLAG_ON_RECEIVE != 0 {
		if staticFilter.DirectionFlags&A.PACKET_FLAG_ON_SEND != 0 {
			filter.Direction = PacketDirectionBoth
		} else {
			filter.Direction = PacketDirectionIn
		}
	} else if staticFilter.DirectionFlags&A.PACKET_FLAG_ON_SEND != 0 {
		filter.Direction = PacketDirectionOut
	}

	// Action
	switch staticFilter.FilterAction {
	case A.FILTER_PACKET_PASS:
		filter.Action = A.FilterActionPass
	case A.FILTER_PACKET_DROP:
		filter.Action = A.FilterActionDrop
	case A.FILTER_PACKET_REDIRECT:
		filter.Action = A.FilterActionRedirect
	case A.FILTER_PACKET_PASS_RDR:
		filter.Action = A.FilterActionPassRedirect
	case A.FILTER_PACKET_DROP_RDR:
		filter.Action = A.FilterActionDropRedirect
	}

	// Data Link Layer
	if staticFilter.ValidFields&A.DATA_LINK_LAYER_VALID != 0 {
		if staticFilter.DataLinkFilter.Selector == A.ETH_802_3 {
			if staticFilter.DataLinkFilter.Eth8023Filter.ValidFields&A.ETH_802_3_SRC_ADDRESS != 0 {
				filter.SourceMacAddress = append(net.HardwareAddr(nil), staticFilter.DataLinkFilter.Eth8023Filter.SourceAddress[:]...)
			}
			if staticFilter.DataLinkFilter.Eth8023Filter.ValidFields&A.ETH_802_3_DEST_ADDRESS != 0 {
				filter.DestinationMacAddress = append(net.HardwareAddr(nil), staticFilter.DataLinkFilter.Eth8023Filter.DestinationAddress[:]...)
			}
			if staticFilter.DataLinkFilter.Eth8023Filter.ValidFields&A.ETH_802_3_PROTOCOL != 0 {
				filter.EthernetType = staticFilter.DataLinkFilter.Eth8023Filter.Protocol
			}
		}
	}

	// Network Layer
	if staticFilter.ValidFields&A.NETWORK_LAYER_VALID != 0 {
		if staticFilter.NetworkFilter.Selector == A.IPV4 {
			if staticFilter.NetworkFilter.GetIPv4().ValidFields&A.IP_V4_FILTER_SRC_ADDRESS != 0 {
				filter.SourceAddress = A.IPv4AddressToIPNet(&staticFilter.NetworkFilter.GetIPv4().SourceAddress)
			}
			if staticFilter.NetworkFilter.GetIPv4().ValidFields&A.IP_V4_FILTER_DEST_ADDRESS != 0 {
				filter.DestinationAddress = A.IPv4AddressToIPNet(&staticFilter.NetworkFilter.GetIPv4().DestinationAddress)
			}
		} else if staticFilter.NetworkFilter.Selector == A.IPV6 {
			if staticFilter.NetworkFilter.GetIPv6().ValidFields&A.IP_V6_FILTER_SRC_ADDRESS != 0 {
				filter.SourceAddress = A.IPv6AddressToIPNet(&staticFilter.NetworkFilter.GetIPv6().SourceAddress)
			}
			if staticFilter.NetworkFilter.GetIPv6().ValidFields&A.IP_V6_FILTER_DEST_ADDRESS != 0 {
				filter.DestinationAddress = A.IPv6AddressToIPNet(&staticFilter.NetworkFilter.GetIPv6().DestinationAddress)
			}
		}
		if staticFilter.NetworkFilter.Selector == A.IPV4 && staticFilter.NetworkFilter.GetIPv4().ValidFields&A.IP_V4_FILTER_PROTOCOL != 0 {
			filter.Protocol = staticFilter.NetworkFilter.GetIPv4().Protocol
		} else if staticFilter.NetworkFilter.Selector == A.IPV6 && staticFilter.NetworkFilter.GetIPv6().ValidFields&A.IP_V6_FILTER_PROTOCOL != 0 {
			filter.Protocol = staticFilter.NetworkFilter.GetIPv6().Protocol
		}

		// Without an address nothing else tells that the entry applies to a single IP version.
		if filter.SourceAddress.IP == nil && filter.DestinationAddress.IP == nil {
			if staticFilter.NetworkFilter.Selector == A.IPV4 && filter.EthernetType != etherTypeIPv4 {
				filter.SourceAddress = net.IPNet{IP: net.IPv4(0, 0, 0, 0), Mask: net.CIDRMask(0, 32)}
			} else if staticFilter.NetworkFilter.Selector == A.IPV6 && filter.EthernetType != etherTypeIPv6 {
				filter.SourceAddress = net.IPNet{IP: make(net.IP, net.IPv6len), Mask: net.CIDRMask(0, 128)}
			}
		}
	}

	// Transport Layer
	if staticFilter.ValidFields&A.TRANSPORT_LAYER_VALID != 0 {
		if staticFilter.TransportFilter.Selector == A.TCPUDP {
			if staticFilter.TransportFilter.GetTCPUDP().ValidFields&A.TCPUDP_SRC_PORT != 0 {
				filter.SourcePort = [2]uint16{staticFilter.TransportFilter.GetTCPUDP().SourcePort.StartRange, staticFilter.TransportFilter.GetTCPUDP().SourcePort.EndRange}
			}
			if staticFilter.TransportFilter.GetTCPUDP().ValidFields&A.TCPUDP_DEST_PORT != 0 {
				filter.DestinationPort = [2]uint16{staticFilter.TransportFilter.GetTCPUDP().DestinationPort.StartRange, staticFilter.TransportFilter.GetTCPUDP().DestinationPort.EndRange}
			}
		}
	}

	if staticFilter.ValidFields&A.PROCESS_ID_VALID != 0 {
		filter.ProcessID = staticFilter.ProcessID
	}
	if staticFilter.ValidFields&A.FILTER_ID_VALID != 0 {
		if !isGeneratedID(staticFilter.UniqueFilterID) && !isCompanionEntry(staticFilter) {
			filter.UniqueFilterID = staticFilter.UniqueFilterID
		}
	}

	filter.StaticFilter = staticFilter
	filter.entries = []A.StaticFilter{withoutStatistics(staticFilter)}
	return &filter
}
