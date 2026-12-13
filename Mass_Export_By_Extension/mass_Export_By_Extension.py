# This python autopsy module will Export all files based on user supplied extensions
#
# Contact: Mark McKinnon [Mark [dot] McKinnon <at> gmail [dot] com]
#
# This is free and unencumbered software released into the public domain.
#
# Anyone is free to copy, modify, publish, use, compile, sell, or
# distribute this software, either in source code form or as a compiled
# binary, for any purpose, commercial or non-commercial, and by any
# means.
#
# In jurisdictions that recognize copyright laws, the author or authors
# of this software dedicate any and all copyright interest in the
# software to the public domain. We make this dedication for the benefit
# of the public at large and to the detriment of our heirs and
# successors. We intend this dedication to be an overt act of
# relinquishment in perpetuity of all present and future rights to this
# software under copyright law.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
# IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY CLAIM, DAMAGES OR
# OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
# ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
# OTHER DEALINGS IN THE SOFTWARE.

# mass_export_by_extension.
# February 2020
# 
# Comments 
#   Version 1.0 - Initial version - February 2020
#   Version 1.1 - Export files with "journal" in the name, validate extensions,
#                 handle non-ASCII paths, report failed exports - December 2026
#

import jarray
import inspect
import os
import re
from subprocess import Popen, PIPE
import json

from javax.swing import JCheckBox
from javax.swing import JButton
from javax.swing import ButtonGroup
from javax.swing import JTextField
from javax.swing import JLabel
from java.awt import GridLayout
from java.awt import GridBagLayout
from java.awt import GridBagConstraints
from javax.swing import JPanel
from javax.swing import JList
from javax.swing import JScrollPane
from javax.swing import JFileChooser
from javax.swing import JComboBox
from javax.swing import JPasswordField
from javax.swing.filechooser import FileNameExtensionFilter

from java.lang import Class
from java.lang import System
from java.lang import IllegalArgumentException
from java.lang import Throwable
from java.sql  import DriverManager, SQLException
from java.util.logging import Level
from java.io import File
from org.sleuthkit.datamodel import SleuthkitCase
from org.sleuthkit.datamodel import AbstractFile
from org.sleuthkit.datamodel import ReadContentInputStream
from org.sleuthkit.datamodel import BlackboardArtifact
from org.sleuthkit.datamodel import BlackboardAttribute
from org.sleuthkit.datamodel import TskData
from org.sleuthkit.autopsy.ingest import IngestModule
from org.sleuthkit.autopsy.ingest.IngestModule import IngestModuleException
from org.sleuthkit.autopsy.ingest import DataSourceIngestModule
from org.sleuthkit.autopsy.ingest import IngestModuleFactoryAdapter
from org.sleuthkit.autopsy.ingest import GenericIngestModuleJobSettings
from org.sleuthkit.autopsy.ingest import IngestModuleIngestJobSettingsPanel
from org.sleuthkit.autopsy.ingest import IngestMessage
from org.sleuthkit.autopsy.ingest import IngestServices
from org.sleuthkit.autopsy.ingest import ModuleDataEvent
from org.sleuthkit.autopsy.coreutils import Logger
from org.sleuthkit.autopsy.coreutils import PlatformUtil
from org.sleuthkit.autopsy.casemodule import Case
from org.sleuthkit.autopsy.casemodule.services import Services
from org.sleuthkit.autopsy.casemodule.services import FileManager
from org.sleuthkit.autopsy.datamodel import ContentUtils


# An extension may contain letters, digits, '_' and '-', plus inner dots for
# multi-part extensions such as tar.gz.  Anything else (SQL wildcards, path
# separators, '..') is rejected, because the extension is used both in a
# database query and as the name of the export sub-directory.
VALID_EXTENSION = re.compile(r'^[\w-]+(\.[\w-]+)*$', re.UNICODE)

# Turn the comma separated 'fileExtension' setting into a tuple
# (valid extensions, rejected entries).  None/empty gives ([], []).
# Whitespace, a leading '*' and leading dots are dropped and extensions are
# lower-cased, e.g. " *.JPG, .docx ,a/b," -> (["jpg", "docx"], ["a/b"]).
def parseExtensionList(extensionString):
    extensionList = []
    invalidList = []
    if extensionString is None:
        return extensionList, invalidList
    for fileExtension in extensionString.split(","):
        entry = fileExtension.strip()
        if not entry:
            continue
        fileExt = entry.lstrip("*").lstrip(".").strip().lower()
        if not fileExt or not VALID_EXTENSION.match(fileExt):
            if entry not in invalidList:
                invalidList.append(entry)
        elif fileExt not in extensionList:
            extensionList.append(fileExt)
    return extensionList, invalidList

def escapeLike(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

# WHERE clause for SleuthkitCase.findAllFilesWhere() that selects all files of
# the data source with the given extension.  This replaces
# FileManager.findFiles(dataSource, "%." + ext), whose query always adds
# "name NOT LIKE '%journal%'" and so silently skipped files such as
# "Journal.docx".  The 'extension' column (part after the last dot) narrows
# the search; the name must still end with ".<ext>", as before, because TSK
# also gives NTFS alternate data streams such as "x.pdf:Zone.Identifier" the
# extension "pdf", and because multi-part extensions (tar.gz) are not in the
# column.  Directories are skipped.
def buildExtensionWhereClause(dataSourceId, fileExt, dirMetaTypes):
    lastPart = fileExt.split(".")[-1]
    likePattern = "%." + escapeLike(fileExt)
    clause = "data_source_obj_id = %d AND LOWER(extension) = LOWER('%s')" % (dataSourceId, lastPart.replace("'", "''"))
    clause += " AND LOWER(name) LIKE LOWER('%s') ESCAPE '\\'" % likePattern.replace("'", "''")
    clause += " AND meta_type NOT IN (%s)" % ", ".join([str(metaType) for metaType in dirMetaTypes])
    return clause

# Text of a Python or Java exception (plain 'except Exception' does not catch
# Java exceptions in Jython, so callers catch (Exception, Throwable)).
def errorText(e):
    try:
        return unicode(e)
    except:
        return repr(e)

def escapeHtml(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# Factory that defines the name and details of the module and allows Autopsy
# to create instances of the modules that will do the analysis.
class MassExportByExtensionIngestModuleFactory(IngestModuleFactoryAdapter):

    def __init__(self):
        self.settings = None

    moduleName = "Mass Export By Extension"
    
    def getModuleDisplayName(self):
        return self.moduleName
    
    def getModuleDescription(self):
        return "Mass Export Of Files By Extension"
    
    def getModuleVersionNumber(self):
        return "1.1"
    
    def getDefaultIngestJobSettings(self):
        return GenericIngestModuleJobSettings()

    def hasIngestJobSettingsPanel(self):
        return True

    def getIngestJobSettingsPanel(self, settings):
        if not isinstance(settings, GenericIngestModuleJobSettings):
            raise IllegalArgumentException("Expected settings argument to be instanceof GenericIngestModuleJobSettings")
        self.settings = settings
        return MassExportByExtensionSettingsWithUISettingsPanel(self.settings)

    def isDataSourceIngestModuleFactory(self):
        return True

    def createDataSourceIngestModule(self, ingestOptions):
        # Use the job settings Autopsy passes in; self.settings is only set when the
        # settings panel was opened.  Never raise here, it would abort the ingest job.
        settings = ingestOptions
        if not isinstance(settings, GenericIngestModuleJobSettings):
            settings = self.settings
        if not isinstance(settings, GenericIngestModuleJobSettings):
            settings = GenericIngestModuleJobSettings()
        return MassExportByExtensionIngestModule(settings)

# Data Source-level ingest module.  One gets created per data source.
class MassExportByExtensionIngestModule(DataSourceIngestModule):

    _logger = Logger.getLogger(MassExportByExtensionIngestModuleFactory.moduleName)

    def log(self, level, msg):
        self._logger.logp(level, self.__class__.__name__, inspect.stack()[1][3], msg)

    def __init__(self, settings):
        self.context = None
        self.local_settings = settings
        self.extensionList = []
        self.invalidList = []
        try:
            self.extensionList, self.invalidList = parseExtensionList(self.local_settings.getSetting('fileExtension'))
        except:
            self.log(Level.WARNING, "Could not read setting 'fileExtension', no files will be exported")

    def postMessage(self, messageType, subject, details=None):
        if details is None:
            message = IngestMessage.createMessage(messageType, MassExportByExtensionIngestModuleFactory.moduleName, subject)
        else:
            message = IngestMessage.createMessage(messageType, MassExportByExtensionIngestModuleFactory.moduleName, subject, details)
        IngestServices.getInstance().postMessage(message)

    # Where any setup and configuration is done
    # 'context' is an instance of org.sleuthkit.autopsy.ingest.IngestJobContext.
    # See: http://sleuthkit.org/autopsy/docs/api-docs/3.1/classorg_1_1sleuthkit_1_1autopsy_1_1ingest_1_1_ingest_job_context.html
    def startUp(self, context):
        self.context = context

        #Show parameters that are passed in
        self.log(Level.INFO, "extensionList  =====>" + repr(self.extensionList))
        
        # Throw an IngestModule.IngestModuleException exception if there was a problem setting up
        # raise IngestModuleException(IngestModule(), "Oh No!")
        pass

    def process(self, dataSource, progressBar):

        self.log(Level.INFO, "Starting to process")

        if self.invalidList:
            invalidText = ", ".join(self.invalidList)
            self.log(Level.WARNING, "Ignoring invalid file extension(s): " + invalidText)
            self.postMessage(IngestMessage.MessageType.WARNING, "Ignored invalid file extension(s): " + invalidText)

        if not self.extensionList:
            self.log(Level.WARNING, "No file extensions configured (setting 'fileExtension' is empty), nothing exported")
            self.postMessage(IngestMessage.MessageType.WARNING, "No file extensions configured - nothing exported")
            return IngestModule.ProcessResult.OK

        skCase = Case.getCurrentCase().getSleuthkitCase()
        dirMetaTypes = [TskData.TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_DIR.getValue(),
                        TskData.TSK_FS_META_TYPE_ENUM.TSK_FS_META_TYPE_VIRT_DIR.getValue()]

        # we don't know how much work there is yet
        progressBar.switchToIndeterminate()

        # Create the export directory, if it exists then continue on processing
        exportDir = os.path.join(Case.getCurrentCase().getExportDirectory(), "Mass_Export")
        self.log(Level.INFO, "Export directory " + exportDir)

        totalExported = 0
        totalFailed = 0
        summary = []
        for fileExt in self.extensionList:
            if self.context.isJobCancelled():
                return IngestModule.ProcessResult.OK
            progressBar.progress("Exporting *." + fileExt)

            try:
                files = skCase.findAllFilesWhere(buildExtensionWhereClause(dataSource.getId(), fileExt, dirMetaTypes))
            except (Exception, Throwable) as e:
                self.log(Level.SEVERE, "Error searching for files with extension " + fileExt + ": " + errorText(e))
                summary.append("*." + fileExt + ": search failed (" + errorText(e) + ")")
                totalFailed += 1
                continue
            numFiles = len(files)
            self.log(Level.INFO, "found " + str(numFiles) + " files for extension ==> " + fileExt)

            expDir = os.path.join(exportDir, fileExt)
            expDirFile = File(expDir)
            if not expDirFile.isDirectory() and not expDirFile.mkdirs():
                self.log(Level.SEVERE, "Could not create export directory " + expDir)
                summary.append("*." + fileExt + ": could not create " + expDir + ", " + str(numFiles) + " file(s) not exported")
                totalFailed += numFiles
                continue

            exported = 0
            failed = 0
            for file in files:
                #self.log(Level.INFO, 'Parent Path is ==> ' + file.getParentPath())
                if self.context.isJobCancelled():
                    return IngestModule.ProcessResult.OK

                extractedFile = os.path.join(expDir, str(file.getId()) + "-" + file.getName())
                try:
                    #self.log(Level.INFO, "Writing file ==> " + file.getName())
                    ContentUtils.writeToFile(file, File(extractedFile))
                    exported += 1
                except (Exception, Throwable) as e:
                    failed += 1
                    self.log(Level.WARNING, "Error writing file " + extractedFile + " (obj_id " + str(file.getId()) + "): " + errorText(e))

            totalExported += exported
            totalFailed += failed
            summary.append("*." + fileExt + ": " + str(exported) + " exported, " + str(failed) + " failed")

        subject = "Export complete: " + str(totalExported) + " file(s) exported, " + str(totalFailed) + " failed"
        details = "<br>".join([escapeHtml(line) for line in summary]) + "<br>Export directory: " + escapeHtml(exportDir)
        if totalFailed:
            subject += " - see the Autopsy log for details"
            messageType = IngestMessage.MessageType.WARNING
        else:
            messageType = IngestMessage.MessageType.INFO
        self.log(Level.INFO, subject)
        self.postMessage(messageType, subject, details)

        return IngestModule.ProcessResult.OK
		
# UI that is shown to user for each ingest job so they can configure the job.
class MassExportByExtensionSettingsWithUISettingsPanel(IngestModuleIngestJobSettingsPanel):
    # Note, we can't use a self.settings instance variable.
    # Rather, self.local_settings is used.
    # https://wiki.python.org/jython/UserGuide#javabean-properties
    # Jython Introspector generates a property - 'settings' on the basis
    # of getSettings() defined in this class. Since only getter function
    # is present, it creates a read-only 'settings' property. This auto-
    # generated read-only property overshadows the instance-variable -
    # 'settings'
    
    # We get passed in a previous version of the settings so that we can
    # prepopulate the UI
    def __init__(self, settings):
        self.local_settings = settings
        self.tag_list = []
        self.initComponents()
        self.customizeComponents()
            
    def setFileExtension(self, event):
        self.local_settings.setSetting('fileExtension', self.fileExtension_TF.getText()) 

    # Create the initial data fields/layout in the UI
    def initComponents(self):
        self.panel0 = JPanel()

        self.rbgPanel0 = ButtonGroup() 
        self.gbPanel0 = GridBagLayout() 
        self.gbcPanel0 = GridBagConstraints() 
        self.panel0.setLayout( self.gbPanel0 ) 

        self.Label_2 = JLabel("List of File Extensions to Export, Comma Separated (e.g. jpg,docx,tar.gz)")
        self.Label_2.setEnabled(True)
        self.gbcPanel0.gridx = 2 
        self.gbcPanel0.gridy = 5 
        self.gbcPanel0.gridwidth = 1 
        self.gbcPanel0.gridheight = 1 
        self.gbcPanel0.fill = GridBagConstraints.BOTH 
        self.gbcPanel0.weightx = 1 
        self.gbcPanel0.weighty = 0 
        self.gbcPanel0.anchor = GridBagConstraints.NORTH 
        self.gbPanel0.setConstraints( self.Label_2, self.gbcPanel0 ) 
        self.panel0.add( self.Label_2 ) 

        self.fileExtension_TF = JTextField(30, focusLost=self.setFileExtension) 
        self.fileExtension_TF.setEnabled(True)
        self.gbcPanel0.gridx = 2
        self.gbcPanel0.gridy = 7 
        self.gbcPanel0.gridwidth = 1 
        self.gbcPanel0.gridheight = 1 
        self.gbcPanel0.fill = GridBagConstraints.BOTH 
        self.gbcPanel0.weightx = 1 
        self.gbcPanel0.weighty = 0 
        self.gbcPanel0.anchor = GridBagConstraints.NORTH 
        self.gbPanel0.setConstraints( self.fileExtension_TF, self.gbcPanel0 ) 
        self.panel0.add( self.fileExtension_TF ) 

        self.Blank_2 = JLabel( " ") 
        self.Blank_2.setEnabled(True)
        self.gbcPanel0.gridx = 2 
        self.gbcPanel0.gridy = 9
        self.gbcPanel0.gridwidth = 1 
        self.gbcPanel0.gridheight = 1 
        self.gbcPanel0.fill = GridBagConstraints.BOTH 
        self.gbcPanel0.weightx = 1 
        self.gbcPanel0.weighty = 0 
        self.gbcPanel0.anchor = GridBagConstraints.NORTH 
        self.gbPanel0.setConstraints( self.Blank_2, self.gbcPanel0 ) 
        self.panel0.add( self.Blank_2 ) 



        self.add(self.panel0)

    # Custom load any data field and initialize the values
    def customizeComponents(self):
        fileExtension = self.local_settings.getSetting('fileExtension')
        if fileExtension is None:
            fileExtension = ""
        self.fileExtension_TF.setText(fileExtension)

    # Return the settings used.  Read the text field here as well: focusLost
    # is not fired if the user clicks Next/Start without leaving the field.
    def getSettings(self):
        self.local_settings.setSetting('fileExtension', self.fileExtension_TF.getText())
        return self.local_settings
