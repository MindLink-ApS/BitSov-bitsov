// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, Writeable};

use crate::logger::{log_error, LdkLogger};
use crate::types::DynStore;
use crate::Error;

pub(crate) trait StorableObject: Clone + Readable + Writeable {
	type Id: StorableObjectId;
	type Update: StorableObjectUpdate<Self>;

	fn id(&self) -> Self::Id;
	fn update(&mut self, update: &Self::Update) -> bool;
	fn to_update(&self) -> Self::Update;
}

pub(crate) trait StorableObjectId: std::hash::Hash + PartialEq + Eq {
	fn encode_to_hex_str(&self) -> String;
}

pub(crate) trait StorableObjectUpdate<SO: StorableObject> {
	fn id(&self) -> SO::Id;
}

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub(crate) enum DataStoreUpdateResult {
	Updated,
	Unchanged,
	NotFound,
}

pub(crate) struct DataStore<SO: StorableObject, L: Deref>
where
	L::Target: LdkLogger,
{
	objects: Mutex<HashMap<SO::Id, SO>>,
	primary_namespace: String,
	secondary_namespace: String,
	kv_store: Arc<DynStore>,
	logger: L,
}

impl<SO: StorableObject, L: Deref> DataStore<SO, L>
where
	L::Target: LdkLogger,
{
	pub(crate) fn new(
		objects: Vec<SO>, primary_namespace: String, secondary_namespace: String,
		kv_store: Arc<DynStore>, logger: L,
	) -> Self {
		let objects =
			Mutex::new(HashMap::from_iter(objects.into_iter().map(|obj| (obj.id(), obj))));
		Self { objects, primary_namespace, secondary_namespace, kv_store, logger }
	}

	pub(crate) fn insert(&self, object: SO) -> Result<bool, Error> {
		let mut locked_objects = self.objects.lock().unwrap();

		self.persist(&object)?;
		let updated = locked_objects.insert(object.id(), object).is_some();
		Ok(updated)
	}

	pub(crate) fn insert_or_update(&self, object: SO) -> Result<bool, Error> {
		let mut locked_objects = self.objects.lock().unwrap();

		// Written before it is changed in memory, see `update` (BitSov patch).
		let new = match locked_objects.get(&object.id()) {
			Some(stored) => {
				let mut changed = stored.clone();
				if !changed.update(&object.to_update()) {
					return Ok(false);
				}
				changed
			},
			None => object,
		};
		self.persist(&new)?;
		locked_objects.insert(new.id(), new);
		Ok(true)
	}

	pub(crate) fn remove(&self, id: &SO::Id) -> Result<(), Error> {
		let removed = self.objects.lock().unwrap().remove(id).is_some();
		if removed {
			let store_key = id.encode_to_hex_str();
			KVStoreSync::remove(
				&*self.kv_store,
				&self.primary_namespace,
				&self.secondary_namespace,
				&store_key,
				false,
			)
			.map_err(|e| {
				log_error!(
					self.logger,
					"Removing object data for key {}/{}/{} failed due to: {}",
					&self.primary_namespace,
					&self.secondary_namespace,
					store_key,
					e
				);
				Error::PersistenceFailed
			})?;
		}
		Ok(())
	}

	/// Check and remove under the same lock as insert/update, including the durable delete.
	pub(crate) fn remove_if<F: FnOnce(&SO) -> bool>(&self, id: &SO::Id, predicate: F) -> Result<bool, Error> {
		let mut objects = self.objects.lock().unwrap();
		if !objects.get(id).is_some_and(predicate) { return Ok(false); }
		KVStoreSync::remove(&*self.kv_store, &self.primary_namespace,
			&self.secondary_namespace, &id.encode_to_hex_str(), false)
			.map_err(|_| Error::PersistenceFailed)?;
		objects.remove(id);
		Ok(true)
	}

	/// Store `object` unless `refuse` objects to the one already stored under its id. The check,
	/// the durable write and the change happen under one lock. Returns the replaced object.
	pub(crate) fn claim<F: FnOnce(&SO) -> Result<(), Error>>(
		&self, object: SO, refuse: F,
	) -> Result<Option<SO>, Error> {
		let mut objects = self.objects.lock().unwrap();
		if let Some(existing) = objects.get(&object.id()) {
			refuse(existing)?;
		}
		self.persist(&object)?;
		Ok(objects.insert(object.id(), object))
	}

	/// Put `with` in the place of `ours` (`None` removes it), only if the stored object is still
	/// exactly `ours`. Returns whether it was.
	pub(crate) fn replace_if_unchanged(&self, ours: &SO, with: Option<SO>) -> Result<bool, Error>
	where
		SO: PartialEq,
	{
		let id = ours.id();
		let mut objects = self.objects.lock().unwrap();
		if objects.get(&id) != Some(ours) {
			return Ok(false);
		}
		match with {
			Some(object) => {
				self.persist(&object)?;
				objects.insert(id, object);
			},
			None => {
				KVStoreSync::remove(
					&*self.kv_store,
					&self.primary_namespace,
					&self.secondary_namespace,
					&id.encode_to_hex_str(),
					false,
				)
				.map_err(|_| Error::PersistenceFailed)?;
				objects.remove(&id);
			},
		}
		Ok(true)
	}

	pub(crate) fn get(&self, id: &SO::Id) -> Option<SO> {
		self.objects.lock().unwrap().get(id).cloned()
	}

	/// The object is changed in memory only after it was written (BitSov patch). If the write fails,
	/// the same update later, for example from a replayed event, is not `Unchanged` but writes.
	pub(crate) fn update(&self, update: &SO::Update) -> Result<DataStoreUpdateResult, Error> {
		let mut locked_objects = self.objects.lock().unwrap();

		if let Some(object) = locked_objects.get_mut(&update.id()) {
			let mut changed = object.clone();
			if changed.update(update) {
				self.persist(&changed)?;
				*object = changed;
				Ok(DataStoreUpdateResult::Updated)
			} else {
				Ok(DataStoreUpdateResult::Unchanged)
			}
		} else {
			Ok(DataStoreUpdateResult::NotFound)
		}
	}

	pub(crate) fn list_filter<F: FnMut(&&SO) -> bool>(&self, f: F) -> Vec<SO> {
		self.objects.lock().unwrap().values().filter(f).cloned().collect::<Vec<SO>>()
	}

	fn persist(&self, object: &SO) -> Result<(), Error> {
		let store_key = object.id().encode_to_hex_str();
		let data = object.encode();
		KVStoreSync::write(
			&*self.kv_store,
			&self.primary_namespace,
			&self.secondary_namespace,
			&store_key,
			data,
		)
		.map_err(|e| {
			log_error!(
				self.logger,
				"Write for key {}/{}/{} failed due to: {}",
				&self.primary_namespace,
				&self.secondary_namespace,
				store_key,
				e
			);
			Error::PersistenceFailed
		})?;
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use lightning::impl_writeable_tlv_based;
	use lightning::util::test_utils::TestLogger;

	use super::*;
	use crate::hex_utils;
	use crate::io::test_utils::InMemoryStore;

	#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
	struct TestObjectId {
		id: [u8; 4],
	}

	impl StorableObjectId for TestObjectId {
		fn encode_to_hex_str(&self) -> String {
			hex_utils::to_string(&self.id)
		}
	}
	impl_writeable_tlv_based!(TestObjectId, { (0, id, required) });

	struct TestObjectUpdate {
		id: TestObjectId,
		data: [u8; 3],
	}
	impl StorableObjectUpdate<TestObject> for TestObjectUpdate {
		fn id(&self) -> TestObjectId {
			self.id
		}
	}

	#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
	struct TestObject {
		id: TestObjectId,
		data: [u8; 3],
	}

	impl StorableObject for TestObject {
		type Id = TestObjectId;
		type Update = TestObjectUpdate;

		fn id(&self) -> Self::Id {
			self.id
		}

		fn update(&mut self, update: &Self::Update) -> bool {
			if self.data != update.data {
				self.data = update.data;
				true
			} else {
				false
			}
		}

		fn to_update(&self) -> Self::Update {
			Self::Update { id: self.id, data: self.data }
		}
	}

	impl_writeable_tlv_based!(TestObject, {
		(0, id, required),
		(2, data, required),
	});

	/// A write that fails leaves the old object, or none, in memory as on disk. The same call again
	/// then writes, instead of finding nothing to do.
	#[test]
	fn a_failed_write_changes_nothing_and_is_made_up_for() {
		let dir = tempfile::tempdir().unwrap();
		let open = || -> DataStore<TestObject, Arc<TestLogger>> {
			let store: Arc<DynStore> =
				Arc::new(lightning_persister::fs_store::FilesystemStore::new(dir.path().into()));
			let stored = KVStoreSync::list(&*store, "objects", "").unwrap();
			let objects = stored.iter().map(|key| {
				let bytes = KVStoreSync::read(&*store, "objects", "", key).unwrap();
				TestObject::read(&mut &bytes[..]).unwrap()
			});
			let objects = objects.collect();
			DataStore::new(objects, "objects".into(), "".into(), store, Arc::new(TestLogger::new()))
		};
		let old = TestObject { id: TestObjectId { id: [1; 4] }, data: [1; 3] };
		open().insert(old).unwrap();

		type Write = fn(&DataStore<TestObject, Arc<TestLogger>>, TestObject) -> Result<(), Error>;
		let update: Write = |store, object| {
			assert_eq!(store.update(&object.to_update())?, DataStoreUpdateResult::Updated);
			Ok(())
		};
		let insert_or_update: Write = |store, object| {
			assert!(store.insert_or_update(object)?);
			Ok(())
		};
		let new = TestObject { id: TestObjectId { id: [2; 4] }, data: [9; 3] };
		for (write, before, after) in [
			(update, Some(old), TestObject { data: [2; 3], ..old }),
			(insert_or_update, Some(TestObject { data: [2; 3], ..old }), TestObject { data: [3; 3], ..old }),
			(insert_or_update, None, new),
		] {
			let store = open();
			// A directory where the object's file belongs: the write fails.
			let file = dir.path().join("objects").join(after.id.encode_to_hex_str());
			let aside = dir.path().join("aside");
			if before.is_some() {
				std::fs::rename(&file, &aside).unwrap();
			}
			std::fs::create_dir_all(file.join("in the way")).unwrap();
			assert_eq!(write(&store, after), Err(Error::PersistenceFailed));
			assert_eq!(store.get(&after.id), before);
			std::fs::remove_dir_all(&file).unwrap();
			if before.is_some() {
				std::fs::rename(&aside, &file).unwrap();
			}
			write(&store, after).unwrap();
			assert_eq!(store.get(&after.id), Some(after));
			assert_eq!(open().get(&after.id), Some(after), "on disk");
		}
	}

	#[test]
	fn data_is_persisted() {
		let store: Arc<DynStore> = Arc::new(InMemoryStore::new());
		let logger = Arc::new(TestLogger::new());
		let primary_namespace = "datastore_test_primary".to_string();
		let secondary_namespace = "datastore_test_secondary".to_string();
		let data_store: DataStore<TestObject, Arc<TestLogger>> = DataStore::new(
			Vec::new(),
			primary_namespace.clone(),
			secondary_namespace.clone(),
			Arc::clone(&store),
			logger,
		);

		let id = TestObjectId { id: [42u8; 4] };
		assert!(data_store.get(&id).is_none());

		let store_key = id.encode_to_hex_str();

		// Check we start empty.
		assert!(KVStoreSync::read(&*store, &primary_namespace, &secondary_namespace, &store_key)
			.is_err());

		// Check we successfully store an object and return `false`
		let object = TestObject { id, data: [23u8; 3] };
		assert_eq!(Ok(false), data_store.insert(object.clone()));
		assert_eq!(Some(object), data_store.get(&id));
		assert!(KVStoreSync::read(&*store, &primary_namespace, &secondary_namespace, &store_key)
			.is_ok());

		// Test re-insertion returns `true`
		let mut override_object = object.clone();
		override_object.data = [24u8; 3];
		assert_eq!(Ok(true), data_store.insert(override_object));
		assert_eq!(Some(override_object), data_store.get(&id));

		// Check update returns `Updated`
		let update = TestObjectUpdate { id, data: [25u8; 3] };
		assert_eq!(Ok(DataStoreUpdateResult::Updated), data_store.update(&update));
		assert_eq!(data_store.get(&id).unwrap().data, [25u8; 3]);

		// Check no-op update yields `Unchanged`
		let update = TestObjectUpdate { id, data: [25u8; 3] };
		assert_eq!(Ok(DataStoreUpdateResult::Unchanged), data_store.update(&update));

		// Check bogus update yields `NotFound`
		let bogus_id = TestObjectId { id: [84u8; 4] };
		let update = TestObjectUpdate { id: bogus_id, data: [12u8; 3] };
		assert_eq!(Ok(DataStoreUpdateResult::NotFound), data_store.update(&update));

		// Check `insert_or_update` inserts unknown objects
		let iou_id = TestObjectId { id: [55u8; 4] };
		let iou_object = TestObject { id: iou_id, data: [34u8; 3] };
		assert_eq!(Ok(true), data_store.insert_or_update(iou_object.clone()));

		// Check `insert_or_update` doesn't update the same object
		assert_eq!(Ok(false), data_store.insert_or_update(iou_object.clone()));

		// Check `insert_or_update` updates if object changed
		let mut new_iou_object = iou_object;
		new_iou_object.data[0] += 1;
		assert_eq!(Ok(true), data_store.insert_or_update(new_iou_object));
	}
}
