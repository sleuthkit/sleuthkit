/*
 * Sleuth Kit Data Model
 *
 * Copyright 2026 Basis Technology Corp.
 * Contact: carrier <at> sleuthkit <dot> org
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.sleuthkit.datamodel;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.junit.AfterClass;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import org.junit.BeforeClass;
import org.junit.Test;

/**
 *
 * Tests the Note apis.
 *
 */
public class NoteTest {

	private static final Logger LOGGER = Logger.getLogger(NoteTest.class.getName());

	private static final String MODULE_NAME = "NoteTest";

	private final static String TEST_DB = "NoteApiTest.db";

	private static SleuthkitCase caseDB;
	private static String dbPath = null;
	private static Image image = null;
	private static FileSystem fs = null;

	private static NoteType commentType;
	private static NoteType summaryType;

	// Backed by real tsk_authors rows, so they are created in setUpClass() once caseDB
	// exists rather than at class load time.
	private static Author ANALYST;
	private static Author OTHER_ANALYST;
	private static Author MODEL;

	public NoteTest() {

	}

	@BeforeClass
	public static void setUpClass() {
		String tempDirPath = System.getProperty("java.io.tmpdir");
		try {
			dbPath = Paths.get(tempDirPath, TEST_DB).toString();

			// Delete the DB file, in case
			java.io.File dbFile = new java.io.File(dbPath);
			dbFile.delete();
			if (dbFile.getParentFile() != null) {
				dbFile.getParentFile().mkdirs();
			}

			caseDB = SleuthkitCase.newCase(dbPath);

			AuthorManager authorManager = caseDB.getAuthorManager();
			ANALYST = authorManager.getOrCreateAuthor(TskData.TSK_AUTHOR_TYPE_ENUM.USER, "user-1", "Alice Analyst");
			OTHER_ANALYST = authorManager.getOrCreateAuthor(TskData.TSK_AUTHOR_TYPE_ENUM.USER, "user-2", "Bob Analyst");
			MODEL = authorManager.getOrCreateAuthor(TskData.TSK_AUTHOR_TYPE_ENUM.AI, "model-1", "Some Model");

			SleuthkitCase.CaseDbTransaction trans = caseDB.beginTransaction();
			image = caseDB.addImage(TskData.TSK_IMG_TYPE_ENUM.TSK_IMG_TYPE_DETECT, 512, 1024, "", Collections.emptyList(), "America/NewYork", null, null, null, "first", trans);
			fs = caseDB.addFileSystem(image.getId(), 0, TskData.TSK_FS_TYPE_ENUM.TSK_FS_TYPE_RAW, 0, 0, 0, 0, 0, "", trans);
			trans.commit();

			commentType = caseDB.getNoteManager().getNoteType(NoteType.BuiltIn.COMMENT.getTypeName()).orElseThrow(()
					-> new TskCoreException("COMMENT note type was not seeded"));
			summaryType = caseDB.getNoteManager().getNoteType(NoteType.BuiltIn.AI_SUMMARY.getTypeName()).orElseThrow(()
					-> new TskCoreException("AI_SUMMARY note type was not seeded"));

			System.out.println("Note Test DB created at: " + dbPath);
		} catch (TskCoreException ex) {
			LOGGER.log(Level.SEVERE, "Failed to create new case", ex);
		}
	}

	@AfterClass
	public static void tearDownClass() {

	}

	/**
	 * The built-in types are seeded on every open, and a consumer can add its
	 * own without a schema change. Adding one twice must give back the same
	 * row, since two clients of a PostgreSQL case can do it at once.
	 */
	@Test
	public void noteTypeTests() throws TskCoreException {
		NoteManager noteManager = caseDB.getNoteManager();

		for (NoteType.BuiltIn builtIn : NoteType.BuiltIn.values()) {
			Optional<NoteType> seeded = noteManager.getNoteType(builtIn.getTypeName());
			assertTrue("Built-in note type " + builtIn.getTypeName() + " was not seeded", seeded.isPresent());
			assertEquals(builtIn.getDisplayName(), seeded.get().getDisplayName().orElse(null));
		}

		NoteType custom = noteManager.getOrAddNoteType("NOTE_TEST_CUSTOM", "Custom");
		NoteType again = noteManager.getOrAddNoteType("NOTE_TEST_CUSTOM", "A different display name");
		assertEquals(custom.getNoteTypeId(), again.getNoteTypeId());
		assertEquals("Custom", again.getDisplayName().orElse(null));

		assertTrue(noteTypeRowCount(caseDB) >= NoteType.BuiltIn.values().length + 1);
	}

	/**
	 * A note on a file records what the caller gave it, and the manager fills
	 * in the columns the caller does not supply: the data source, and the
	 * self reference that makes it its own thread root.
	 */
	@Test
	public void addNoteTests() throws TskCoreException {
		AbstractFile file = addFile("addNote.txt");

		Note note = addNote(caseDB, new NewNoteRequest(file.getId(), commentType,
				"Looks like a dropper", "{\"priority\":\"HIGH\"}", ANALYST, null, null, null, null));

		assertEquals(file.getId(), note.getObjectId());
		assertEquals("Looks like a dropper", note.getBody());
		assertEquals("{\"priority\":\"HIGH\"}", note.getPayload().orElse(null));
		assertEquals(ANALYST, note.getAuthor());
		assertEquals(TskData.TSK_AUTHOR_TYPE_ENUM.USER, note.getAuthor().getType());
		assertFalse(note.getConfiguration().isPresent());
		assertFalse(note.getModifiedTime().isPresent());
		assertFalse(note.isDeleted());

		// Derived by the manager, not passed in.
		assertEquals(Long.valueOf(image.getId()), note.getDataSourceObjectId().orElse(null));
		assertEquals(note.getNoteId(), note.getRootNoteId());

		// What was written is what comes back.
		List<Note> read = notesOn(caseDB, file.getId());
		assertEquals(1, read.size());
		assertNoteEquals(note, read.get(0));

		// An AI note carries the prompt version, so a bad answer can be told from an old one.
		Note aiNote = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "Nothing notable",
				null, MODEL, "prompt-v1", null, null, null));
		assertEquals(TskData.TSK_AUTHOR_TYPE_ENUM.AI, aiNote.getAuthor().getType());
		assertEquals("prompt-v1", aiNote.getConfiguration().orElse(null));

		assertEquals(2, notesOn(caseDB, file.getId()).size());
		assertEquals(1, notesOn(caseDB, file.getId(), commentType).size());
	}

	/**
	 * A reply joins its parent's thread and reads back with it in one query. A
	 * reply on a different object is rejected, so a thread cannot span objects.
	 */
	@Test
	public void threadTests() throws TskCoreException {
		AbstractFile file = addFile("thread.txt");
		AbstractFile otherFile = addFile("threadOther.txt");

		Note root = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Is this expected?", ANALYST));
		Note reply = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "No, it is not",
				null, OTHER_ANALYST, null, root.getNoteId(), null, null));
		Note replyToReply = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Agreed",
				null, ANALYST, null, reply.getNoteId(), null, null));

		assertEquals(root.getNoteId(), reply.getRootNoteId());
		assertEquals(root.getNoteId(), replyToReply.getRootNoteId());
		assertEquals(Long.valueOf(reply.getNoteId()), replyToReply.getParentNoteId().orElse(null));

		List<Note> thread = thread(caseDB, root.getNoteId());
		assertEquals(3, thread.size());
		assertEquals(root.getNoteId(), thread.get(0).getNoteId());

		try {
			addNote(caseDB, new NewNoteRequest(otherFile.getId(), commentType, "Wrong object",
					null, ANALYST, null, root.getNoteId(), null, null));
			fail("Expected a reply on a different object to be rejected");
		} catch (TskCoreException ex) {
			assertTrue(ex.getMessage().contains("cannot span objects"));
		}
	}

	/**
	 * Revising edits in place: the note keeps its own id and root, gets new
	 * text, and picks up a modified time.
	 */
	@Test
	public void reviseNoteTests() throws TskCoreException {
		AbstractFile file = addFile("revise.txt");

		Note first = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "First draft", ANALYST));
		assertFalse(first.getModifiedTime().isPresent());

		Note second = reviseNote(caseDB, first.getNoteId(), "Second draft", "{\"v\":2}", null, ANALYST);

		assertEquals(first.getNoteId(), second.getNoteId());
		assertEquals(first.getRootNoteId(), second.getRootNoteId());
		assertEquals(first.getCreatedTime(), second.getCreatedTime());
		assertEquals("Second draft", second.getBody());
		assertEquals("{\"v\":2}", second.getPayload().orElse(null));
		assertTrue(second.getModifiedTime().isPresent());

		Optional<Note> reread = noteById(caseDB, first.getNoteId());
		assertTrue(reread.isPresent());
		assertEquals("Second draft", reread.get().getBody());
		assertEquals(second.getModifiedTime(), reread.get().getModifiedTime());

		assertEquals(1, notesOn(caseDB, file.getId(), commentType).size());

		// A model revising its own summary is the same author with a newer prompt.
		Note summary = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "Nothing yet", MODEL));
		Note regenerated = reviseNote(caseDB, summary.getNoteId(), "One notable item", null, "prompt-v2", MODEL);
		assertEquals("prompt-v2", regenerated.getConfiguration().orElse(null));
	}

	/**
	 * You revise your own note and reply to someone else's. There is no path
	 * that rewrites another person's words under their name, so a note has one
	 * author for its whole life.
	 */
	@Test
	public void reviseRejectsADifferentAuthorTest() throws TskCoreException {
		AbstractFile file = addFile("author.txt");

		Note note = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Mine", ANALYST));
		try {
			reviseNote(caseDB, note.getNoteId(), "Not yours to edit", null, null, OTHER_ANALYST);
			fail("Expected revising another author's note to be rejected");
		} catch (TskCoreException ex) {
			assertTrue(ex.getMessage().contains("different author"));
		}

		// The name space is not split by type, so a model that happens to share the
		// analyst's name is still a different author.
		try {
			Author modelWithAnalystName = caseDB.getAuthorManager().getOrCreateAuthor(
					TskData.TSK_AUTHOR_TYPE_ENUM.AI, ANALYST.getName(), "Some Model");
			reviseNote(caseDB, note.getNoteId(), "Not yours either", null, null, modelWithAnalystName);
			fail("Expected revising under a different author type to be rejected");
		} catch (TskCoreException ex) {
			assertTrue(ex.getMessage().contains("different author"));
		}

		// Nothing was written.
		assertEquals("Mine", noteById(caseDB, note.getNoteId()).get().getBody());
		assertFalse(noteById(caseDB, note.getNoteId()).get().getModifiedTime().isPresent());
	}

	/**
	 * A note written in a batch of several must be indistinguishable from one
	 * written in a batch of one on the columns the manager derives. That is the
	 * whole reason the self reference is back-filled rather than
	 * pre-allocated.
	 */
	@Test
	public void batchAndSingleParityTest() throws TskCoreException {
		NoteManager noteManager = caseDB.getNoteManager();
		AbstractFile file = addFile("parity.txt");

		Note single = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Written one at a time", ANALYST));

		SleuthkitCase.CaseDbTransaction trans = caseDB.beginTransaction();
		List<Note> batch;
		try {
			batch = noteManager.addNotes(Arrays.asList(
					new NewNoteRequest(file.getId(), commentType, "Written in a batch", ANALYST),
					new NewNoteRequest(file.getId(), commentType, "Also in the batch", ANALYST)), trans);
			trans.commit();
			trans = null;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}

		assertEquals(2, batch.size());
		assertEquals("Written in a batch", batch.get(0).getBody());
		assertEquals("Also in the batch", batch.get(1).getBody());

		for (Note note : batch) {
			assertEquals("Batch root note should be its own thread root", note.getNoteId(), note.getRootNoteId());
			assertEquals(single.getDataSourceObjectId(), note.getDataSourceObjectId());
		}

		// The returned objects have to match what was persisted, since callers use them
		// without reading back.
		for (Note note : batch) {
			assertNoteEquals(note, noteById(caseDB, note.getNoteId()).get());
		}

		// A reply written in a batch inherits its parent's thread the same way a reply
		// written on its own does.
		trans = caseDB.beginTransaction();
		List<Note> replies;
		try {
			replies = noteManager.addNotes(Collections.singletonList(
					new NewNoteRequest(file.getId(), commentType, "Batched reply", null, ANALYST, null, single.getNoteId(), null, null)), trans);
			trans.commit();
			trans = null;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
		assertEquals(single.getNoteId(), replies.get(0).getRootNoteId());
	}

	/**
	 * A multi-row INSERT returns its generated ids in whatever order the engine
	 * emits them, so check that a batch comes back matched to the requests that
	 * produced it: same order, same values, each note its own thread root.
	 */
	@Test
	public void batchedInsertPathTest() throws TskCoreException {
		NoteManager noteManager = caseDB.getNoteManager();
		AbstractFile file = addFile("batchedPath.txt");

		List<NewNoteRequest> requests = new ArrayList<>();
		for (int i = 0; i < 5; i++) {
			requests.add(new NewNoteRequest(file.getId(), commentType, "Note " + i,
					"{\"i\":" + i + "}", ANALYST, null, null, null, 1700000000000L + i));
		}

		SleuthkitCase.CaseDbTransaction trans = caseDB.beginTransaction();
		List<Note> batched;
		try {
			batched = noteManager.addNotes(requests, trans);
			trans.commit();
			trans = null;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}

		assertEquals(5, batched.size());
		for (int i = 0; i < 5; i++) {
			Note note = batched.get(i);
			assertEquals("Batched notes must come back in request order", "Note " + i, note.getBody());
			assertEquals("{\"i\":" + i + "}", note.getPayload().orElse(null));
			assertEquals(1700000000000L + i, note.getCreatedTime());
			assertEquals(note.getNoteId(), note.getRootNoteId());
			assertNoteEquals(note, noteById(caseDB, note.getNoteId()).get());
		}

		// A reply written in a batch picks up its parent's thread just as one
		// written in a batch of its own does.
		trans = caseDB.beginTransaction();
		try {
			List<Note> reply = noteManager.addNotes(Collections.singletonList(
					new NewNoteRequest(file.getId(), commentType, "Batched reply", null, ANALYST, null, batched.get(0).getNoteId(), null, null)),
					trans);
			trans.commit();
			trans = null;
			assertEquals(batched.get(0).getNoteId(), reply.get(0).getRootNoteId());
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
	}

	/**
	 * A hard delete takes the thread underneath the note with it. A soft
	 * delete keeps the row so that a colleague's reply is not lost because
	 * someone retracted the note it hangs from.
	 */
	@Test
	public void deleteNoteTests() throws TskCoreException {
		AbstractFile file = addFile("delete.txt");

		Note root = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Retract me", ANALYST));
		Note reply = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Replying",
				null, OTHER_ANALYST, null, root.getNoteId(), null, null));

		deleteNote(caseDB, root.getNoteId(), NoteManager.DeleteMode.SOFT);
		List<Note> afterSoftDelete = thread(caseDB, root.getNoteId());
		assertEquals(2, afterSoftDelete.size());
		assertTrue(afterSoftDelete.get(0).isDeleted());
		assertFalse("A soft delete must not touch the replies", afterSoftDelete.get(1).isDeleted());

		// A retraction stands. Revising the note would otherwise quietly bring it back
		// under a new body.
		try {
			reviseNote(caseDB, root.getNoteId(), "Actually, let me rephrase", null, null, ANALYST);
			fail("Expected revising a deleted note to be rejected");
		} catch (TskCoreException ex) {
			assertTrue(ex.getMessage().contains("has been deleted"));
		}
		assertTrue(noteById(caseDB, root.getNoteId()).get().isDeleted());

		reviseNote(caseDB, reply.getNoteId(), "Replying, more carefully", null, null, OTHER_ANALYST);
		Note replyToReply = addNote(caseDB, new NewNoteRequest(file.getId(), commentType, "Reply to the reply",
				null, ANALYST, null, reply.getNoteId(), null, null));

		deleteNote(caseDB, root.getNoteId(), NoteManager.DeleteMode.HARD);
		assertTrue(thread(caseDB, root.getNoteId()).isEmpty());
		assertFalse(noteById(caseDB, reply.getNoteId()).isPresent());
		assertFalse("The cascade takes the reply's own reply with it", noteById(caseDB, replyToReply.getNoteId()).isPresent());

		assertTrue(notesOn(caseDB, file.getId()).isEmpty());
	}

	/**
	 * A table of items needs a note count per row without loading any prose.
	 * A soft-deleted note is still counted, so the badge and the list behind
	 * it always agree.
	 */
	@Test
	public void batchReadTests() throws TskCoreException {
		AbstractFile fileOne = addFile("batchReadOne.txt");
		AbstractFile fileTwo = addFile("batchReadTwo.txt");
		AbstractFile fileThree = addFile("batchReadThree.txt");

		Note revised = addNote(caseDB, new NewNoteRequest(fileOne.getId(), commentType, "First", ANALYST));
		reviseNote(caseDB, revised.getNoteId(), "Second", null, null, ANALYST);
		addNote(caseDB, new NewNoteRequest(fileTwo.getId(), commentType, "Only one", ANALYST));
		addNote(caseDB, new NewNoteRequest(fileTwo.getId(), summaryType, "A summary", MODEL));

		List<Long> objIds = Arrays.asList(fileOne.getId(), fileTwo.getId(), fileThree.getId());

		Map<Long, List<Note>> comments = notesOnEach(caseDB, objIds, commentType);
		assertEquals(1, comments.get(fileOne.getId()).size());
		assertEquals("Second", comments.get(fileOne.getId()).get(0).getBody());
		assertEquals(1, comments.get(fileTwo.getId()).size());
		assertFalse("Objects with no note are absent from the map", comments.containsKey(fileThree.getId()));

		Map<Long, Integer> counts = noteCounts(caseDB, objIds, commentType);
		assertEquals(Integer.valueOf(1), counts.get(fileOne.getId()));
		assertEquals(Integer.valueOf(1), counts.get(fileTwo.getId()));

		// The badge count and the list behind it have to agree, retractions included.
		// Whether a retraction is shown is the consumer's ruling, not this manager's.
		deleteNote(caseDB, revised.getNoteId(), NoteManager.DeleteMode.SOFT);
		assertEquals(notesOn(caseDB, fileOne.getId(), commentType).size(),
				(int) noteCounts(caseDB, objIds, commentType).get(fileOne.getId()));

		List<Note> summaries = notesInDataSource(caseDB, image.getId(), summaryType);
		assertTrue(summaries.stream().anyMatch(note -> note.getObjectId() == fileTwo.getId()));
	}

	/**
	 * A panel showing several kinds of note about each of many items reads them
	 * in one query rather than one per type, and can restrict the read to an
	 * author type so that a model is never shown its own output as evidence.
	 */
	@Test
	public void multiTypeBatchReadTests() throws TskCoreException {
		NoteManager noteManager = caseDB.getNoteManager();
		AbstractFile fileOne = addFile("multiTypeOne.txt");
		AbstractFile fileTwo = addFile("multiTypeTwo.txt");
		AbstractFile fileThree = addFile("multiTypeThree.txt");

		Note revised = addNote(caseDB, new NewNoteRequest(fileOne.getId(), commentType, "First", ANALYST));
		reviseNote(caseDB, revised.getNoteId(), "Second", null, null, ANALYST);
		addNote(caseDB, new NewNoteRequest(fileOne.getId(), summaryType, "A summary", MODEL));
		addNote(caseDB, new NewNoteRequest(fileTwo.getId(), commentType, "Only one", ANALYST));

		List<Long> objIds = Arrays.asList(fileOne.getId(), fileTwo.getId(), fileThree.getId());
		List<NoteType> bothTypes = Arrays.asList(commentType, summaryType);

		// One query covers both types, contributing one row per note.
		Map<Long, List<Note>> notes = noteManager.getCurrentNotes(objIds, bothTypes, null);
		assertEquals(2, notes.get(fileOne.getId()).size());
		assertEquals(1, notes.get(fileTwo.getId()).size());
		assertFalse("Objects with no note are absent from the map", notes.containsKey(fileThree.getId()));

		Map<Long, Map<NoteType, Integer>> counts = noteManager.getCurrentNoteCounts(objIds, bothTypes, null);
		assertEquals(Integer.valueOf(1), counts.get(fileOne.getId()).get(commentType));
		assertEquals(Integer.valueOf(1), counts.get(fileOne.getId()).get(summaryType));
		assertEquals(Integer.valueOf(1), counts.get(fileTwo.getId()).get(commentType));
		assertFalse("A type with no note is absent from the inner map",
				counts.get(fileTwo.getId()).containsKey(summaryType));
		assertFalse(counts.containsKey(fileThree.getId()));

		// The multi-type count must agree with the multi-type list it counts.
		assertEquals(notes.get(fileOne.getId()).size(),
				counts.get(fileOne.getId()).values().stream().mapToInt(Integer::intValue).sum());

		// Author filter: only the model's note survives, and an object whose notes are
		// all human-written drops out of the map entirely.
		Map<Long, List<Note>> aiOnly = noteManager.getCurrentNotes(objIds, bothTypes,
				Arrays.asList(TskData.TSK_AUTHOR_TYPE_ENUM.AI));
		assertEquals(1, aiOnly.get(fileOne.getId()).size());
		assertEquals(summaryType.getNoteTypeId(), aiOnly.get(fileOne.getId()).get(0).getType().getNoteTypeId());
		assertFalse(aiOnly.containsKey(fileTwo.getId()));

		Map<Long, Map<NoteType, Integer>> userCounts = noteManager.getCurrentNoteCounts(objIds, bothTypes,
				Arrays.asList(TskData.TSK_AUTHOR_TYPE_ENUM.USER));
		assertEquals(Integer.valueOf(1), userCounts.get(fileOne.getId()).get(commentType));
		assertFalse("The model's summary is filtered out", userCounts.get(fileOne.getId()).containsKey(summaryType));

		// An empty collection selects nothing rather than everything, so it is rejected
		// outright instead of quietly widening the read.
		try {
			noteManager.getCurrentNotes(objIds, Collections.<NoteType>emptyList(), null);
			fail("An empty type collection should be rejected");
		} catch (TskCoreException expected) {
		}
		try {
			noteManager.getCurrentNoteCounts(objIds, bothTypes, Collections.<TskData.TSK_AUTHOR_TYPE_ENUM>emptyList());
			fail("An empty author type collection should be rejected");
		} catch (TskCoreException expected) {
		}
	}

	/**
	 * The reasoning behind a finding lives in the note and the score lives in
	 * the analysis result, linked both ways. The attribute holds the note's
	 * own id, which is stable since editing a note does not replace its row.
	 */
	@Test
	public void analysisResultLinkTest() throws TskCoreException, Blackboard.BlackboardException {
		AbstractFile file = addFile("finding.txt");

		AnalysisResultAdded added = file.newAnalysisResult(
				new BlackboardArtifact.Type(BlackboardArtifact.ARTIFACT_TYPE.TSK_INTERESTING_FILE_HIT),
				Score.SCORE_LIKELY_NOTABLE, "Suspicious executable", "", "", Collections.emptyList());
		AnalysisResult result = added.getAnalysisResult();

		Note note = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType,
				"Signed by an unknown publisher and launched from a temp folder",
				"{\"mitre\":[\"T1204\"]}", MODEL, null, null, result.getId(), null));
		assertEquals(Long.valueOf(result.getId()), note.getAnalysisResultId().orElse(null));

		result.addAttribute(new BlackboardAttribute(BlackboardAttribute.Type.TSK_ASSOCIATED_NOTE_ID, MODULE_NAME, note.getNoteId()));

		// Revising the note must not invalidate the attribute.
		reviseNote(caseDB, note.getNoteId(), "Also seen contacting a known bad host", null, "prompt-v2", MODEL);

		AnalysisResult reread = caseDB.getBlackboard().getAnalysisResultById(result.getId());
		BlackboardAttribute noteAttribute = reread.getAttribute(BlackboardAttribute.Type.TSK_ASSOCIATED_NOTE_ID);
		Optional<Note> resolved = noteById(caseDB, noteAttribute.getValueLong());
		assertTrue(resolved.isPresent());
		assertEquals("Also seen contacting a known bad host", resolved.get().getBody());

		// A note about a finding is anchored on it and has no analysis result of its
		// own; a note explaining the finding is the other way round.
		Note comment = addNote(caseDB, new NewNoteRequest(result.getId(), commentType, "I disagree with this", ANALYST));
		assertFalse(comment.getAnalysisResultId().isPresent());
		assertEquals(1, notesOn(caseDB, result.getId(), commentType).size());
	}

	/**
	 * A case level note hangs from the case object, which is a root level
	 * object with no parent and therefore no data source.
	 */
	@Test
	public void caseObjectTests() throws TskCoreException {
		long caseObjId = caseDB.getCaseObjectId();
		assertTrue("A case object should have been created", caseObjId > 0);

		Note summary = addNote(caseDB, new NewNoteRequest(caseObjId, summaryType,
				"Two hosts, one confirmed compromise", null, MODEL, null, null, null, null));
		assertFalse("A case level note has no data source", summary.getDataSourceObjectId().isPresent());
		assertEquals(1, notesOn(caseDB, caseObjId, summaryType).size());

		// The case object is parentless, so it turns up in the root object query. That
		// query throws on a root type it does not recognise.
		List<Content> roots = caseDB.getRootObjects();
		assertEquals(1, roots.size());
		assertEquals(image.getId(), roots.get(0).getId());

		assertCaseObjectRowCount(caseDB, 1);
	}

	/**
	 * Reopening a case must find the recorded case object rather than making a
	 * second one, since the get-or-create runs on every open and not only at
	 * creation.
	 */
	@Test
	public void caseObjectIsStableAcrossOpensTest() throws Exception {
		String reopenDbPath = newDbPath("NoteApiCaseObjectTest.db");

		SleuthkitCase reopenCase = SleuthkitCase.newCase(reopenDbPath);
		long originalId;
		try {
			originalId = reopenCase.getCaseObjectId();
			assertTrue(originalId > 0);
		} finally {
			reopenCase.close();
		}

		reopenCase = SleuthkitCase.openCase(reopenDbPath);
		try {
			assertEquals(originalId, reopenCase.getCaseObjectId());
			assertCaseObjectRowCount(reopenCase, 1);
		} finally {
			reopenCase.close();
		}
	}

	/**
	 * Opening a 9.6 case, the 4.15.0 release's schema, must add everything 9.7
	 * has and the case object, and leave a database that behaves like a new one.
	 * The 9.6 database is made by taking a new case back apart, which is as close
	 * as this test can get without a build of the older schema.
	 */
	@Test
	public void upgradeFromSchema9dot6Test() throws Exception {
		String upgradeDbPath = newDbPath("NoteApiUpgradeTest.db");

		SleuthkitCase newCase = SleuthkitCase.newCase(upgradeDbPath);
		newCase.close();

		try (java.sql.Connection connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + upgradeDbPath);
				Statement s = connection.createStatement()) {

			// Part 1
			s.executeUpdate("DROP INDEX tsk_files_os_account_obj_id_index");
			s.executeUpdate("DROP INDEX tsk_data_artifacts_os_account_obj_id_index");
			s.executeUpdate("DROP INDEX tsk_files_datasrc_name_size_index");
			// Part 2
			s.executeUpdate("DROP TABLE tsk_os_account_names");
			// Part 3
			s.executeUpdate("DROP TABLE tsk_notes");
			s.executeUpdate("DROP TABLE tsk_note_types");
			s.executeUpdate("DROP TABLE tsk_authors");
			s.executeUpdate("DELETE FROM tsk_db_info_extended WHERE name = 'CASE_OBJECT_ID'");
			s.executeUpdate("DELETE FROM tsk_objects WHERE type = " + TskData.ObjectType.CASE.getObjectType());
			// Part 4
			s.executeUpdate("DROP INDEX tsk_os_account_attributes_os_account_obj_id_idx");
			s.executeUpdate("UPDATE tsk_db_info SET schema_minor_ver = 6");
			s.executeUpdate("UPDATE tsk_db_info_extended SET value = '6' WHERE name = 'SCHEMA_MINOR_VERSION'");
		}

		SleuthkitCase upgradedCase = SleuthkitCase.openCase(upgradeDbPath);
		try {
			try (SleuthkitCase.CaseDbConnection connection = upgradedCase.getConnection();
					Statement s = connection.createStatement();
					ResultSet rs = s.executeQuery("SELECT schema_ver, schema_minor_ver FROM tsk_db_info")) {
				rs.next();
				assertEquals(9, rs.getInt("schema_ver"));
				assertEquals(8, rs.getInt("schema_minor_ver"));
			} catch (SQLException ex) {
				throw new TskCoreException("Error reading the schema version", ex);
			}

			// Every part of the upgrade is back.
			try (SleuthkitCase.CaseDbConnection connection = upgradedCase.getConnection();
					Statement s = connection.createStatement();
					ResultSet rs = s.executeQuery("SELECT name FROM sqlite_master WHERE name IN ("
							+ "'tsk_files_os_account_obj_id_index', 'tsk_data_artifacts_os_account_obj_id_index', "
							+ "'tsk_files_datasrc_name_size_index', 'tsk_os_account_names', 'tsk_os_account_names_name_idx', "
							+ "'tsk_notes', 'tsk_note_types', 'tsk_authors', 'tsk_os_account_attributes_os_account_obj_id_idx')")) {
				int found = 0;
				while (rs.next()) {
					found++;
				}
				assertEquals(9, found);
			} catch (SQLException ex) {
				throw new TskCoreException("Error reading the upgraded schema", ex);
			}

			// The upgraded case has the note tables, the seeded types and a case object,
			// and writing a note through them works the same as on a new case.
			assertCaseObjectRowCount(upgradedCase, 1);
			NoteManager noteManager = upgradedCase.getNoteManager();
			NoteType upgradedCommentType = noteManager.getNoteType(NoteType.BuiltIn.COMMENT.getTypeName()).get();

			// A different case database has its own tsk_authors rows, so the author has to
			// be resolved through this case rather than reusing one from caseDB.
			Author upgradedAnalyst = upgradedCase.getAuthorManager().getOrCreateAuthor(
					TskData.TSK_AUTHOR_TYPE_ENUM.USER, "user-1", "Alice Analyst");

			Note note = addNote(upgradedCase, new NewNoteRequest(upgradedCase.getCaseObjectId(),
					upgradedCommentType, "Written after the upgrade", upgradedAnalyst));
			assertEquals(note.getNoteId(), note.getRootNoteId());
			assertFalse(note.getDataSourceObjectId().isPresent());

			Note revision = reviseNote(upgradedCase, note.getNoteId(), "Revised after the upgrade", null, null, upgradedAnalyst);
			assertEquals(note.getNoteId(), revision.getNoteId());
			assertEquals(1, notesOn(upgradedCase, upgradedCase.getCaseObjectId(), upgradedCommentType).size());
		} finally {
			upgradedCase.close();
		}
	}

	/**
	 * A failure on a note that already has text records the error and leaves
	 * the text, its configuration and its modified time alone, so the note holds
	 * both its last good text and the error. Writing the text again clears it.
	 */
	@Test
	public void recordFailureOnNoteWithTextTest() throws TskCoreException {
		AbstractFile file = addFile("failureWithText.txt");
		Note note = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "The good summary", null, MODEL,
				"prompt-1", null, null, null));
		Note revised = reviseNote(caseDB, note.getNoteId(), "The good summary, revised", "{\"a\":1}", "prompt-2", MODEL);
		assertFalse(revised.getLastError().isPresent());
		assertFalse(revised.getLastErrorTime().isPresent());

		long before = System.currentTimeMillis();
		Note failed = recordFailure(caseDB, file.getId(), summaryType, MODEL, "The model declined to answer.");
		long after = System.currentTimeMillis();

		assertEquals(note.getNoteId(), failed.getNoteId());
		assertEquals("The model declined to answer.", failed.getLastError().orElse(null));
		assertTrue(failed.getLastErrorTime().get() >= before && failed.getLastErrorTime().get() <= after);
		assertFalse(failed.isFailureOnly());
		assertEquals("The good summary, revised", failed.getBody());
		assertEquals("{\"a\":1}", failed.getPayload().orElse(null));
		assertEquals("prompt-2", failed.getConfiguration().orElse(null));
		assertEquals(revised.getModifiedTime(), failed.getModifiedTime());

		// What was stored is what came back, and there is still one note.
		List<Note> stored = notesOn(caseDB, file.getId(), summaryType);
		assertEquals(1, stored.size());
		assertNoteEquals(failed, stored.get(0));

		// The note is an answer, with an error beside it, so the ordinary read returns it.
		List<Note> current = currentNotes(caseDB, file.getId(), summaryType, false);
		assertEquals(1, current.size());
		assertEquals("The model declined to answer.", current.get(0).getLastError().orElse(null));

		// A newer failure replaces the older one rather than adding a note.
		Note failedAgain = recordFailure(caseDB, file.getId(), summaryType, MODEL, "The gateway could not be reached.");
		assertEquals(note.getNoteId(), failedAgain.getNoteId());
		assertEquals("The gateway could not be reached.", failedAgain.getLastError().orElse(null));
		assertEquals(1, notesOn(caseDB, file.getId(), summaryType).size());

		// Writing the text is what clears the error.
		Note cleared = reviseNote(caseDB, note.getNoteId(), "A new summary", null, "prompt-3", MODEL);
		assertFalse(cleared.getLastError().isPresent());
		assertFalse(cleared.getLastErrorTime().isPresent());
		assertFalse(noteById(caseDB, note.getNoteId()).get().getLastError().isPresent());
		assertFalse(noteById(caseDB, note.getNoteId()).get().getLastErrorTime().isPresent());
	}

	/**
	 * Changing only the payload is not writing the text again: the text, its
	 * configuration, when it was written and a recorded error all stay, so a flag
	 * kept beside an answer cannot hide when the answer was made or why the
	 * attempt after it failed.
	 */
	@Test
	public void revisePayloadLeavesTextTimeAndErrorTest() throws TskCoreException {
		AbstractFile file = addFile("payloadOnly.txt");
		Note note = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "The summary", null, MODEL,
				"prompt-1", null, null, null));
		Note revised = reviseNote(caseDB, note.getNoteId(), "The summary", "{\"stale\":false}", "prompt-1", MODEL);
		recordFailure(caseDB, file.getId(), summaryType, MODEL, "The model declined to answer.");
		Note before = noteById(caseDB, note.getNoteId()).get();

		Note changed = revisePayload(caseDB, note.getNoteId(), "{\"stale\":true}", MODEL);

		assertEquals("{\"stale\":true}", changed.getPayload().orElse(null));
		assertEquals("The summary", changed.getBody());
		assertEquals("prompt-1", changed.getConfiguration().orElse(null));
		assertEquals(revised.getModifiedTime(), changed.getModifiedTime());
		assertEquals(before.getLastError(), changed.getLastError());
		assertEquals(before.getLastErrorTime(), changed.getLastErrorTime());
		assertEquals("The model declined to answer.", changed.getLastError().orElse(null));
		assertNoteEquals(changed, noteById(caseDB, note.getNoteId()).get());

		// A payload can be cleared too.
		assertFalse(revisePayload(caseDB, note.getNoteId(), null, MODEL).getPayload().isPresent());

		// A note never revised keeps no modified time.
		Note fresh = addNote(caseDB, new NewNoteRequest(addFile("payloadOnlyFresh.txt").getId(), summaryType, "Fresh", MODEL));
		assertFalse(revisePayload(caseDB, fresh.getNoteId(), "{}", MODEL).getModifiedTime().isPresent());
	}

	/** Only the author changes a payload, only a live note can be changed, and the arguments are required. */
	@Test
	public void revisePayloadRejectsBadCallsTest() throws TskCoreException {
		AbstractFile file = addFile("payloadBad.txt");
		Note note = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "Text", MODEL));
		NoteManager noteManager = caseDB.getNoteManager();

		try {
			revisePayload(caseDB, note.getNoteId(), "{}", ANALYST);
			fail("Another author's note should not be changed");
		} catch (TskCoreException expected) {
			// expected
		}
		try {
			revisePayload(caseDB, Long.MAX_VALUE, "{}", MODEL);
			fail("A missing note should be rejected");
		} catch (TskCoreException expected) {
			// expected
		}
		deleteNote(caseDB, note.getNoteId(), NoteManager.DeleteMode.SOFT);
		try {
			revisePayload(caseDB, note.getNoteId(), "{}", MODEL);
			fail("A retracted note should not be changed");
		} catch (TskCoreException expected) {
			// expected
		}

		SleuthkitCase.CaseDbTransaction trans = caseDB.beginTransaction();
		try {
			try {
				noteManager.revisePayload(note.getNoteId(), "{}", null, trans);
				fail("A missing author should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
			try {
				noteManager.revisePayload(note.getNoteId(), "{}", MODEL, null);
				fail("A missing transaction should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
		} finally {
			trans.rollback();
		}
		assertFalse(noteById(caseDB, note.getNoteId()).get().getPayload().isPresent());
	}

	/**
	 * When the first attempt fails there is no note to put the error on, so one is
	 * created with no text. It is not an answer: the ordinary reads and the counts
	 * leave it out, which is what keeps a consumer that treats "a note exists" as
	 * "this was answered" from believing it. A later success fills in that same note.
	 */
	@Test
	public void recordFailureWithNoNoteTest() throws TskCoreException {
		AbstractFile file = addFile("failureOnly.txt");

		Note failed = recordFailure(caseDB, file.getId(), summaryType, MODEL, "The model declined to answer.");

		assertTrue(failed.isFailureOnly());
		assertEquals("", failed.getBody());
		assertEquals("The model declined to answer.", failed.getLastError().orElse(null));
		assertTrue(failed.getLastErrorTime().isPresent());
		assertEquals(failed.getNoteId(), failed.getRootNoteId());
		assertEquals(Long.valueOf(image.getId()), failed.getDataSourceObjectId().orElse(null));
		assertNoteEquals(failed, notesOn(caseDB, file.getId(), summaryType).get(0));

		// Not an answer: not in the ordinary read, not in the counts, there only when asked for.
		assertTrue(currentNotes(caseDB, file.getId(), summaryType, false).isEmpty());
		assertTrue(caseDB.getNoteManager().getCurrentNoteCounts(Collections.singletonList(file.getId()),
				Collections.singletonList(summaryType), null).isEmpty());
		List<Note> asked = currentNotes(caseDB, file.getId(), summaryType, true);
		assertEquals(1, asked.size());
		assertEquals(failed.getNoteId(), asked.get(0).getNoteId());

		// Failing again updates that note, it does not add another.
		Note failedAgain = recordFailure(caseDB, file.getId(), summaryType, MODEL, "The gateway could not be reached.");
		assertEquals(failed.getNoteId(), failedAgain.getNoteId());
		assertEquals(1, notesOn(caseDB, file.getId(), summaryType).size());
		assertEquals("The gateway could not be reached.", failedAgain.getLastError().orElse(null));

		// A success fills it in: same note, now an answer with no error.
		Note answered = reviseNote(caseDB, failed.getNoteId(), "The summary at last", null, "prompt-1", MODEL);
		assertEquals(failed.getNoteId(), answered.getNoteId());
		assertFalse(answered.isFailureOnly());
		assertFalse(answered.getLastError().isPresent());
		assertEquals(1, notesOn(caseDB, file.getId(), summaryType).size());
		assertEquals(1, currentNotes(caseDB, file.getId(), summaryType, false).size());
		assertEquals(Integer.valueOf(1), caseDB.getNoteManager().getCurrentNoteCounts(
				Collections.singletonList(file.getId()), Collections.singletonList(summaryType), null)
				.get(file.getId()).get(summaryType));
	}

	/**
	 * A failure is recorded on the author's own note: another author's note of the
	 * same type on the same object is neither written to nor mistaken for it.
	 */
	@Test
	public void recordFailureIsPerAuthorTest() throws TskCoreException {
		AbstractFile file = addFile("failurePerAuthor.txt");
		Note models = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "From the model", MODEL));

		Note failed = recordFailure(caseDB, file.getId(), summaryType, ANALYST, "The analyst's attempt failed.");

		assertTrue(failed.getNoteId() != models.getNoteId());
		assertTrue(failed.isFailureOnly());
		assertFalse(noteById(caseDB, models.getNoteId()).get().getLastError().isPresent());
		assertEquals(2, notesOn(caseDB, file.getId(), summaryType).size());
	}

	/**
	 * A retracted note is not the author's live note, so a failure does not
	 * resurrect it: it gets a note of its own.
	 */
	@Test
	public void recordFailureIgnoresRetractedNoteTest() throws TskCoreException {
		AbstractFile file = addFile("failureRetracted.txt");
		Note retracted = addNote(caseDB, new NewNoteRequest(file.getId(), summaryType, "Retracted", MODEL));
		deleteNote(caseDB, retracted.getNoteId(), NoteManager.DeleteMode.SOFT);

		Note failed = recordFailure(caseDB, file.getId(), summaryType, MODEL, "It failed.");

		assertTrue(failed.getNoteId() != retracted.getNoteId());
		assertTrue(noteById(caseDB, retracted.getNoteId()).get().isDeleted());
		assertFalse(noteById(caseDB, retracted.getNoteId()).get().getLastError().isPresent());
	}

	/** A failure needs a message, a type, an author and a transaction. */
	@Test
	public void recordFailureRejectsBadArgumentsTest() throws TskCoreException {
		AbstractFile file = addFile("failureBadArgs.txt");
		NoteManager noteManager = caseDB.getNoteManager();
		SleuthkitCase.CaseDbTransaction trans = caseDB.beginTransaction();
		try {
			try {
				noteManager.recordFailure(file.getId(), summaryType, MODEL, "", trans);
				fail("An empty message should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
			try {
				noteManager.recordFailure(file.getId(), summaryType, MODEL, null, trans);
				fail("A missing message should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
			try {
				noteManager.recordFailure(file.getId(), null, MODEL, "It failed.", trans);
				fail("A missing type should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
			try {
				noteManager.recordFailure(file.getId(), summaryType, null, "It failed.", trans);
				fail("A missing author should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
			try {
				noteManager.recordFailure(file.getId(), summaryType, MODEL, "It failed.", null);
				fail("A missing transaction should be rejected");
			} catch (TskCoreException expected) {
				// expected
			}
		} finally {
			trans.rollback();
		}
		assertTrue(notesOn(caseDB, file.getId(), summaryType).isEmpty());
	}

	/**
	 * Opening a 9.7 case, the schema CT 4.0.0 shipped with, must add the two
	 * failure columns and leave every existing note reading as having no error.
	 * The 9.7 database is made by taking a new case back apart.
	 */
	@Test
	public void upgradeFromSchema9dot7Test() throws Exception {
		String upgradeDbPath = newDbPath("NoteApiUpgrade97Test.db");

		SleuthkitCase newCase = SleuthkitCase.newCase(upgradeDbPath);
		long caseObjectId;
		Note existing;
		try {
			caseObjectId = newCase.getCaseObjectId();
			Author author = newCase.getAuthorManager().getOrCreateAuthor(TskData.TSK_AUTHOR_TYPE_ENUM.AI, "model-1", "Some Model");
			NoteType type = newCase.getNoteManager().getNoteType(NoteType.BuiltIn.AI_SUMMARY.getTypeName()).get();
			existing = addNote(newCase, new NewNoteRequest(caseObjectId, type, "Written under 9.7", author));
		} finally {
			newCase.close();
		}

		try (java.sql.Connection connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + upgradeDbPath);
				Statement s = connection.createStatement()) {
			s.executeUpdate("ALTER TABLE tsk_notes DROP COLUMN last_error");
			s.executeUpdate("ALTER TABLE tsk_notes DROP COLUMN last_error_time");
			s.executeUpdate("UPDATE tsk_db_info SET schema_minor_ver = 7");
			s.executeUpdate("UPDATE tsk_db_info_extended SET value = '7' WHERE name = 'SCHEMA_MINOR_VERSION'");
		}

		SleuthkitCase upgradedCase = SleuthkitCase.openCase(upgradeDbPath);
		try {
			try (SleuthkitCase.CaseDbConnection connection = upgradedCase.getConnection();
					Statement s = connection.createStatement();
					ResultSet rs = s.executeQuery("SELECT schema_ver, schema_minor_ver FROM tsk_db_info")) {
				rs.next();
				assertEquals(9, rs.getInt("schema_ver"));
				assertEquals(8, rs.getInt("schema_minor_ver"));
			} catch (SQLException ex) {
				throw new TskCoreException("Error reading the schema version", ex);
			}

			// The note written before the upgrade is untouched and has no error.
			Note read = noteById(upgradedCase, existing.getNoteId()).get();
			assertEquals("Written under 9.7", read.getBody());
			assertFalse(read.getLastError().isPresent());
			assertFalse(read.getLastErrorTime().isPresent());

			// And the new columns work.
			Author author = upgradedCase.getAuthorManager().getOrCreateAuthor(TskData.TSK_AUTHOR_TYPE_ENUM.AI, "model-1", "Some Model");
			NoteType type = upgradedCase.getNoteManager().getNoteType(NoteType.BuiltIn.AI_SUMMARY.getTypeName()).get();
			Note failed = recordFailure(upgradedCase, caseObjectId, type, author, "Failed after the upgrade.");
			assertEquals(existing.getNoteId(), failed.getNoteId());
			assertEquals("Failed after the upgrade.", noteById(upgradedCase, existing.getNoteId()).get().getLastError().orElse(null));
		} finally {
			upgradedCase.close();
		}
	}

	/** The notes the ordinary read returns, or with the failure-only ones too. */
	private static List<Note> currentNotes(SleuthkitCase skCase, long objId, NoteType type, boolean includeFailureOnly)
			throws TskCoreException {
		Map<Long, List<Note>> byObject = skCase.getNoteManager().getCurrentNotes(
				Collections.singletonList(objId), Collections.singletonList(type), null, includeFailureOnly);
		return byObject.getOrDefault(objId, Collections.emptyList());
	}

	/** Change only a note's payload and commit it. */
	private static Note revisePayload(SleuthkitCase skCase, long noteId, String payload, Author author)
			throws TskCoreException {
		SleuthkitCase.CaseDbTransaction trans = skCase.beginTransaction();
		try {
			Note note = skCase.getNoteManager().revisePayload(noteId, payload, author, trans);
			trans.commit();
			trans = null;
			return note;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
	}

	/** Record a failure on a note and commit it. */
	private static Note recordFailure(SleuthkitCase skCase, long objId, NoteType type, Author author, String message)
			throws TskCoreException {
		SleuthkitCase.CaseDbTransaction trans = skCase.beginTransaction();
		try {
			Note note = skCase.getNoteManager().recordFailure(objId, type, author, message, trans);
			trans.commit();
			trans = null;
			return note;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
	}

	/**
	 * Make a path for a scratch case database, removing any file left behind by
	 * an earlier run.
	 */
	private static String newDbPath(String fileName) {
		String path = Paths.get(System.getProperty("java.io.tmpdir"), fileName).toString();
		new java.io.File(path).delete();
		return path;
	}

	// ------------------------------------------------------------------
	// Row observation
	//
	// NoteManager exposes one read - getCurrentNotes(objIds, types, authorTypes) -
	// because that is the only one a consumer needs today. These tests have to see
	// rows that read does not return: whole threads, notes by id. They query for
	// them directly, and hydrate through the manager's own getNoteFromResultSet()
	// rather than building Notes here, so a column added to the table cannot
	// quietly go unasserted.
	// ------------------------------------------------------------------
	/**
	 * Run a note query and hydrate the rows.
	 *
	 * @param where A WHERE clause body, without the keyword. Ordering is always
	 *              oldest first, as the manager's own reads are.
	 */
	private static List<Note> query(SleuthkitCase skCase, String where) throws TskCoreException {
		List<Note> notes = new ArrayList<>();
		try (SleuthkitCase.CaseDbConnection connection = skCase.getConnection();
				Statement s = connection.createStatement();
				ResultSet rs = connection.executeQuery(s,
						NoteManager.NOTE_SELECT + "WHERE " + where + NoteManager.NOTE_ORDER)) {

			while (rs.next()) {
				notes.add(NoteManager.getNoteFromResultSet(rs));
			}
			return notes;
		} catch (SQLException ex) {
			throw new TskCoreException("Error reading notes for " + where, ex);
		}
	}

	/** Every note on an object, every type, retractions included. */
	private static List<Note> notesOn(SleuthkitCase skCase, long objId) throws TskCoreException {
		return query(skCase, "notes.obj_id = " + objId);
	}

	/** Every note of one type on an object, retractions included. */
	private static List<Note> notesOn(SleuthkitCase skCase, long objId, NoteType type) throws TskCoreException {
		return query(skCase, "notes.obj_id = " + objId + " AND notes.note_type_id = " + type.getNoteTypeId());
	}

	/** Every note of one type anywhere in a data source. */
	private static List<Note> notesInDataSource(SleuthkitCase skCase, long dataSourceObjId, NoteType type)
			throws TskCoreException {
		return query(skCase, "notes.data_source_obj_id = " + dataSourceObjId
				+ " AND notes.note_type_id = " + type.getNoteTypeId());
	}

	/** A whole thread, oldest first. */
	private static List<Note> thread(SleuthkitCase skCase, long rootNoteId) throws TskCoreException {
		return query(skCase, "notes.root_note_id = " + rootNoteId);
	}

	/** One note by the id of the revision. */
	private static Optional<Note> noteById(SleuthkitCase skCase, long noteId) throws TskCoreException {
		List<Note> notes = query(skCase, "notes.note_id = " + noteId);
		return notes.isEmpty() ? Optional.empty() : Optional.of(notes.get(0));
	}

	/** How many note types the case has, seeded and consumer-added together. */
	private static int noteTypeRowCount(SleuthkitCase skCase) throws TskCoreException {
		try (SleuthkitCase.CaseDbConnection connection = skCase.getConnection();
				Statement s = connection.createStatement();
				ResultSet rs = connection.executeQuery(s, "SELECT COUNT(*) AS count FROM tsk_note_types")) {

			rs.next();
			return rs.getInt("count");
		} catch (SQLException ex) {
			throw new TskCoreException("Error counting note types", ex);
		}
	}

	/** Every note of one type on each of many objects, keyed by object. */
	private static Map<Long, List<Note>> notesOnEach(SleuthkitCase skCase, Collection<Long> objIds, NoteType type)
			throws TskCoreException {
		Map<Long, List<Note>> byObject = new HashMap<>();
		for (Long objId : objIds) {
			List<Note> notes = notesOn(skCase, objId, type);
			if (!notes.isEmpty()) {
				byObject.put(objId, notes);
			}
		}
		return byObject;
	}

	/** Note counts of one type per object, retractions included. */
	private static Map<Long, Integer> noteCounts(SleuthkitCase skCase, Collection<Long> objIds, NoteType type)
			throws TskCoreException {
		Map<Long, Integer> counts = new HashMap<>();
		for (Long objId : objIds) {
			int count = notesOn(skCase, objId, type).size();
			if (count > 0) {
				counts.put(objId, count);
			}
		}
		return counts;
	}

	/**
	 * Revise one note and commit it. The manager's reviseNote() writes as part
	 * of the caller's transaction; these tests have nothing to commit alongside
	 * it, so the transaction is opened here rather than in every test.
	 */
	private static Note reviseNote(SleuthkitCase skCase, long noteId, String body, String payload,
			String configuration, Author author) throws TskCoreException {
		SleuthkitCase.CaseDbTransaction trans = skCase.beginTransaction();
		try {
			Note revision = skCase.getNoteManager().reviseNote(noteId, body, payload, configuration, author, trans);
			trans.commit();
			trans = null;
			return revision;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
	}

	/** Delete one note, which the manager only offers as a collection. */
	private static void deleteNote(SleuthkitCase skCase, long noteId, NoteManager.DeleteMode mode)
			throws TskCoreException {
		skCase.getNoteManager().deleteNotes(Collections.singletonList(noteId), mode);
	}

	/**
	 * Add one note and commit it.
	 *
	 * NoteManager.addNotes() writes as part of the caller's transaction, which
	 * is the only write it offers: the caller is the one that knows whether a
	 * note belongs with anything else in the same commit. These tests assert on
	 * one note at a time and have nothing to commit alongside it, so the
	 * transaction is opened here rather than in every test.
	 */
	private static Note addNote(SleuthkitCase skCase, NewNoteRequest request) throws TskCoreException {
		SleuthkitCase.CaseDbTransaction trans = skCase.beginTransaction();
		try {
			Note note = skCase.getNoteManager().addNotes(Collections.singletonList(request), trans).get(0);
			trans.commit();
			trans = null;
			return note;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
	}

	/**
	 * Assert that the case has exactly the expected number of case objects, and
	 * that the recorded id names one of them.
	 */
	private static void assertCaseObjectRowCount(SleuthkitCase skCase, int expected) throws TskCoreException {
		try (SleuthkitCase.CaseDbConnection connection = skCase.getConnection();
				Statement s = connection.createStatement()) {

			try (ResultSet rs = s.executeQuery("SELECT COUNT(*) AS count FROM tsk_objects WHERE type = "
					+ TskData.ObjectType.CASE.getObjectType() + " AND par_obj_id IS NULL")) {
				rs.next();
				assertEquals(expected, rs.getInt("count"));
			}

			try (ResultSet rs = s.executeQuery("SELECT value FROM tsk_db_info_extended WHERE name = 'CASE_OBJECT_ID'")) {
				assertTrue("CASE_OBJECT_ID should be recorded", rs.next());
				assertEquals(skCase.getCaseObjectId(), Long.parseLong(rs.getString("value")));
			}
		} catch (SQLException ex) {
			throw new TskCoreException("Error counting case objects", ex);
		}
	}

	/**
	 * Assert that two notes are the same row.
	 */
	private static void assertNoteEquals(Note expected, Note actual) {
		assertEquals(expected.getNoteId(), actual.getNoteId());
		assertEquals(expected.getObjectId(), actual.getObjectId());
		assertEquals(expected.getDataSourceObjectId(), actual.getDataSourceObjectId());
		assertEquals(expected.getType().getNoteTypeId(), actual.getType().getNoteTypeId());
		assertEquals(expected.getBody(), actual.getBody());
		assertEquals(expected.getPayload(), actual.getPayload());
		assertEquals(expected.getAuthor(), actual.getAuthor());
		// equals() is on the author id alone, so the rest of the author is checked
		// here: a read builds it from a join, and the wrong column would go unnoticed.
		assertEquals(expected.getAuthor().getType(), actual.getAuthor().getType());
		assertEquals(expected.getAuthor().getName(), actual.getAuthor().getName());
		assertEquals(expected.getAuthor().getDisplayName(), actual.getAuthor().getDisplayName());
		assertEquals(expected.getConfiguration(), actual.getConfiguration());
		assertEquals(expected.getCreatedTime(), actual.getCreatedTime());
		assertEquals(expected.getModifiedTime(), actual.getModifiedTime());
		assertEquals(expected.getParentNoteId(), actual.getParentNoteId());
		assertEquals(expected.getRootNoteId(), actual.getRootNoteId());
		assertEquals(expected.isDeleted(), actual.isDeleted());
		assertEquals(expected.getAnalysisResultId(), actual.getAnalysisResultId());
		assertEquals(expected.getLastError(), actual.getLastError());
		assertEquals(expected.getLastErrorTime(), actual.getLastErrorTime());
	}

	/**
	 * Add a file to annotate.
	 */
	private static AbstractFile addFile(String name) throws TskCoreException {
		SleuthkitCase.CaseDbTransaction trans = caseDB.beginTransaction();
		try {
			FsContent file = caseDB.addFileSystemFile(image.getId(), fs.getId(), name, 0, 0,
					TskData.TSK_FS_ATTR_TYPE_ENUM.TSK_FS_ATTR_TYPE_DEFAULT, 0, TskData.TSK_FS_NAME_FLAG_ENUM.ALLOC,
					(short) 0, 200, 0, 0, 0, 0, null, null, null, false, fs, null, null, new ArrayList<>(), trans);
			trans.commit();
			trans = null;
			return file;
		} finally {
			if (trans != null) {
				trans.rollback();
			}
		}
	}
}
